//! In-browser Rust session protection. The M36 Hub supplies the transport and UI.
#[cfg(target_arch = "wasm32")]
mod wasm {
    use aegis_authorization::SignedGrant;
    use aegis_crypto::{ClientHello, ClientPending, Context, ServerHello, SessionKeys};
    use aegis_pairing::{handshake_binding, pairing_proof, pairing_verifier, valid_code};
    use aegis_wire::{Command, Frame, Kind, CLIENT_KEY_CONFIRM, SERVER_KEY_CONFIRM};
    use sha2::{Digest, Sha256, Sha384};
    use wasm_bindgen::prelude::*;
    use zeroize::{Zeroize, Zeroizing};
    #[wasm_bindgen]
    pub struct StreamDigest {
        name: String,
        hash: Sha256,
        format: aegis_wire::stream::Format,
    }
    #[wasm_bindgen]
    impl StreamDigest {
        #[wasm_bindgen(constructor)]
        pub fn new(name: String) -> Self {
            Self {
                name,
                hash: Sha256::new(),
                format: Default::default(),
            }
        }
        pub fn push(&mut self, data: &[u8]) -> bool {
            if !self.format.push(&self.name, data) {
                return false;
            }
            self.hash.update(data);
            true
        }
        pub fn finish(self) -> String {
            if !self.format.finish(&self.name) {
                return String::new();
            }
            hex::encode(self.hash.finalize())
        }
    }
    fn err(e: impl std::fmt::Debug) -> JsValue {
        JsValue::from_str(&format!("{e:?}"))
    }
    fn decode_one(wire: &[u8]) -> Result<Frame, JsValue> {
        let mut input = wire;
        let frame = Frame::read_from(&mut input).map_err(err)?;
        if !input.is_empty() {
            return Err(err("trailing bytes"));
        }
        Ok(frame)
    }
    // Keep browser-side command policy separately testable. The host remains
    // authoritative: these checks are defense in depth, not a replacement for
    // signed grants, host consent, or the host's frame/input replay ledger.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum OutboundRejection {
        ControlNotApproved,
        ServerOnly,
        StaleFrameOrInput,
    }

    impl OutboundRejection {
        fn message(self) -> &'static str {
            match self {
                Self::ControlNotApproved => "control not approved",
                Self::ServerOnly => "server-only command or out-of-order grant",
                Self::StaleFrameOrInput => "stale frame or input counter",
            }
        }
    }

    fn check_outbound_scope(
        command: &Command,
        control_approved: bool,
        last_frame: u64,
        next_input: u64,
    ) -> Result<(), OutboundRejection> {
        match command {
            Command::DesktopInput { .. }
            | Command::Pointer { .. }
            | Command::Click { .. }
            | Command::Text { .. }
                if !control_approved =>
            {
                Err(OutboundRejection::ControlNotApproved)
            }
            Command::Frame { .. }
            | Command::Report { .. }
            | Command::Error { .. }
            | Command::Status { .. }
            | Command::AuthorizationGrant { .. } => Err(OutboundRejection::ServerOnly),
            Command::Pointer {
                frame_index,
                input_index,
                ..
            }
            | Command::DesktopInput {
                frame_index,
                input_index,
                ..
            }
            | Command::Click {
                frame_index,
                input_index,
                ..
            }
            | Command::Text {
                frame_index,
                input_index,
                ..
            } if *frame_index != last_frame || *input_index != next_input || last_frame == 0 => {
                Err(OutboundRejection::StaleFrameOrInput)
            }
            _ => Ok(()),
        }
    }

    #[wasm_bindgen]
    pub struct BrowserCrypto {
        pending: Option<ClientPending>,
        keys: Option<SessionKeys>,
        hello: Option<ClientHello>,
        server: Option<ServerHello>,
        pairing_code: Zeroizing<String>,
        confirmed: bool,
        confirmation_sent: bool,
        pairing_sent: bool,
        require_grant: bool,
        grant_sent: bool,
        exchange: bool,
        web_permission: Option<bool>,
        highest_frame: u64,
        last_frame: u64,
        next_input: u64,
        approval: Option<String>,
    }
    #[wasm_bindgen]
    impl BrowserCrypto {
        #[wasm_bindgen(constructor)]
        /// Require the original random 256-bit one-time code, not its public
        /// verifier. This changes the experimental M11 constructor contract.
        pub fn new(
            tenant: String,
            endpoint: String,
            technician: String,
            pairing_code: String,
        ) -> Result<BrowserCrypto, JsValue> {
            if !valid_code(&pairing_code) {
                return Err(err("one-time pairing code required"));
            }
            let grant_id = pairing_verifier(&pairing_code);
            Self::initialize(tenant, endpoint, technician, pairing_code, grant_id)
        }
        pub fn for_personal(
            id: &str,
            technician: &str,
            public: &str,
            key: String,
            pointer: bool,
        ) -> Result<BrowserCrypto, JsValue> {
            let key = Zeroizing::new(key);
            let pin = hex::decode(public).map_err(err)?;
            if pin.len() != 97 || pin[0] != 4 || !valid_code(&key) {
                return Err(err("invalid personal credential"));
            }
            let scope =
                aegis_pairing::personal_scope(id, technician, true, pointer).map_err(err)?;
            let mut session = Self::initialize(
                "local".into(),
                "personal-host-v1".into(),
                scope,
                key.to_string(),
                aegis_pairing::personal_route(&pin),
            )?;
            session.web_permission = Some(pointer);
            Ok(session)
        }
        fn initialize(
            tenant: String,
            endpoint: String,
            technician: String,
            pairing_code: String,
            grant_id: String,
        ) -> Result<BrowserCrypto, JsValue> {
            let pending = ClientPending::new(Context {
                tenant,
                endpoint,
                technician,
                grant_id,
            })
            .map_err(err)?;
            Ok(Self {
                pending: Some(pending),
                keys: None,
                hello: None,
                server: None,
                pairing_code: Zeroizing::new(pairing_code),
                confirmed: false,
                confirmation_sent: false,
                pairing_sent: false,
                require_grant: false,
                grant_sent: false,
                exchange: false,
                web_permission: None,
                highest_frame: 0,
                last_frame: 0,
                next_input: 1,
                approval: None,
            })
        }
        pub fn for_web(
            id: &str,
            technician_key: &str,
            code: String,
            pointer: bool,
        ) -> Result<BrowserCrypto, JsValue> {
            let code = Zeroizing::new(code);
            let hex = |s: &str| {
                s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            };
            if id.len() != 32
                || technician_key.len() != 64
                || !hex(id)
                || !hex(technician_key)
                || code.len() != 16
                || !code
                    .bytes()
                    .all(|c| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&c))
            {
                return Err(err("invalid browser pairing"));
            }
            let mut hash = Sha256::new();
            hash.update(b"AEGIS-ATTENDED-LAN-CODE-V1\0");
            hash.update(code.as_bytes());
            let mut bytes = hash.finalize();
            let secret = hex::encode(&bytes[..]);
            bytes.zeroize();
            let mut session = Self::new(
                "lab".into(),
                "attended-host".into(),
                format!("web:{id}:{technician_key}"),
                secret,
            )?;
            session.web_permission = Some(pointer);
            Ok(session)
        }
        /// Enrolled operator only. Check the previously provisioned public key
        /// before generating any session proof, even when the Hub presents another key.
        pub fn for_preapproved(
            id: &str,
            technician: &str,
            support: &str,
            public: &str,
            credential: String,
            pointer: bool,
        ) -> Result<BrowserCrypto, JsValue> {
            let credential = Zeroizing::new(credential);
            let pin = hex::decode(public).map_err(err)?;
            let secret = aegis_pairing::preapproved_secret(
                &credential,
                support,
                &pin,
                technician,
                id,
                true,
                pointer,
            )
            .map_err(|_| err("wrong access key or host identity"))?;
            let mut session = Self::new(
                "lab".into(),
                "attended-host".into(),
                format!("managed:{id}:{technician}"),
                secret,
            )?;
            session.web_permission = Some(pointer);
            Ok(session)
        }
        pub fn fingerprint(key: &str) -> Result<String, JsValue> {
            if key.len() != 194 || !key.starts_with("04") {
                return Err(err("invalid host key"));
            }
            Ok(hex::encode_upper(
                &Sha256::digest(hex::decode(key).map_err(err)?)[..10],
            ))
        }
        /// Strict authorized mode. Unlike the legacy laboratory constructor,
        /// it refuses all host approval and control until an encrypted,
        /// coordinator-issued signed grant has been sent. No downgrade path.
        pub fn new_authorized(
            tenant: String,
            endpoint: String,
            technician: String,
            pairing_code: String,
        ) -> Result<BrowserCrypto, JsValue> {
            let mut session = Self::new(tenant, endpoint, technician, pairing_code)?;
            session.require_grant = true;
            Ok(session)
        }
        pub fn client_hello_frame(&self) -> Result<Vec<u8>, JsValue> {
            let pending = self
                .pending
                .as_ref()
                .ok_or_else(|| err("handshake already consumed"))?;
            let payload = serde_json::to_vec(pending.hello()).map_err(err)?;
            if payload.len() > 8192 {
                return Err(err("handshake too large"));
            }
            let mut data = Vec::new();
            Frame {
                kind: Kind::ClientHello,
                sequence: 0,
                payload,
            }
            .write_to(&mut data)
            .map_err(err)?;
            Ok(data)
        }
        pub fn finish_server_frame(
            &mut self,
            wire: &[u8],
            pinned_sec1_hex: &str,
        ) -> Result<(), JsValue> {
            if self.keys.is_some() {
                return Err(err("session already established"));
            }
            let frame = decode_one(wire)?;
            if frame.kind != Kind::ServerHello || frame.sequence != 0 || frame.payload.len() > 8192
            {
                return Err(err("unexpected handshake frame"));
            }
            let reply: ServerHello = serde_json::from_slice(&frame.payload).map_err(err)?;
            let pinned = hex::decode(pinned_sec1_hex).map_err(err)?;
            let pending = self
                .pending
                .take()
                .ok_or_else(|| err("no pending handshake"))?;
            let hello = pending.hello().clone();
            let keys = pending.finish(&reply, &pinned).map_err(err)?;
            self.keys = Some(keys);
            self.hello = Some(hello);
            self.server = Some(reply);
            Ok(())
        }
        pub fn client_key_confirmation_frame(&mut self) -> Result<Vec<u8>, JsValue> {
            if self.confirmed || self.confirmation_sent {
                return Err(err("key confirmation already sent"));
            }
            let keys = self
                .keys
                .as_mut()
                .ok_or_else(|| err("no authenticated keys"))?;
            let frame = keys.seal(CLIENT_KEY_CONFIRM).map_err(err)?;
            let mut data = Vec::new();
            frame.write_to(&mut data).map_err(err)?;
            self.confirmation_sent = true;
            Ok(data)
        }
        pub fn verify_server_key_confirmation(&mut self, wire: &[u8]) -> Result<(), JsValue> {
            if self.confirmed || !self.confirmation_sent {
                return Err(err("missing or duplicate key confirmation"));
            }
            let frame = decode_one(wire)?;
            let keys = self
                .keys
                .as_mut()
                .ok_or_else(|| err("no authenticated keys"))?;
            let clear = keys.open(&frame).map_err(err)?;
            if clear != SERVER_KEY_CONFIRM {
                return Err(err("key confirmation failed"));
            }
            self.confirmed = true;
            Ok(())
        }
        /// Produce the encrypted transcript-bound HMAC proof required by the
        /// M14 attended host *after* two-way key confirmation. The browser
        /// transport must transmit this frame and wait for host consent before
        /// sending any other operation. No WSS client is implemented here.
        pub fn client_pairing_proof_frame(&mut self) -> Result<Vec<u8>, JsValue> {
            if !self.confirmed || self.pairing_sent {
                return Err(err(
                    "key confirmation required or pairing proof already sent",
                ));
            }
            let hello = self
                .hello
                .as_ref()
                .ok_or_else(|| err("client hello unavailable"))?;
            let server = self
                .server
                .as_ref()
                .ok_or_else(|| err("server hello unavailable"))?;
            let binding = handshake_binding(hello, server).map_err(err)?;
            // pairing_proof returns a 48-byte array. Keep the array protected
            // by Zeroizing, but pass the actual byte slice to the AEAD API.
            let proof: Zeroizing<[u8; 48]> =
                Zeroizing::new(pairing_proof(&self.pairing_code, &binding).map_err(err)?);
            let keys = self.keys.as_mut().ok_or_else(|| err("keys unavailable"))?;
            let proof_bytes: &[u8] = &proof[..];
            let frame = keys.seal(proof_bytes).map_err(err)?;
            let mut data = Vec::new();
            frame.write_to(&mut data).map_err(err)?;
            self.pairing_code.zeroize();
            self.pairing_sent = true;
            // Keep the *typed* ClientHello until coordinator grant binding is
            // verified; the one-time pairing secret is already erased.
            self.server = None;
            Ok(data)
        }
        /// Submit a signed grant as the FIRST encrypted command after pairing
        /// proof and before host approval. The host independently verifies the
        /// signature, device pin, issuer, expiry and one-use grant ID.
        /// This only emits encrypted bytes; WSS/WebRTC transport is separate.
        pub fn client_authorization_grant_frame(
            &mut self,
            signed_grant_json: &str,
        ) -> Result<Vec<u8>, JsValue> {
            if !self.require_grant
                || !self.confirmed
                || !self.pairing_sent
                || self.grant_sent
                || self.approval.is_some()
                || signed_grant_json.len() > 8192
            {
                return Err(err("grant mode/sequence invalid or oversized"));
            }
            let signed: SignedGrant = serde_json::from_str(signed_grant_json).map_err(err)?;
            let hello = self
                .hello
                .as_ref()
                .ok_or_else(|| err("ClientHello no longer available"))?;
            let serialized = serde_json::to_vec(hello).map_err(err)?;
            if signed.claims.tenant != hello.context.tenant
                || signed.claims.device != hello.context.endpoint
                || signed.claims.technician_subject != hello.context.technician
                || signed.claims.pairing_verifier_sha384 != hello.context.grant_id
                || signed.claims.client_hello_sha384 != hex::encode(Sha384::digest(serialized))
            {
                return Err(err(
                    "coordinator grant does not bind this browser handshake",
                ));
            }
            let cmd = Command::AuthorizationGrant {
                signed_grant_json: signed_grant_json.into(),
            };
            let bytes = cmd.to_json().map_err(err)?;
            let keys = self
                .keys
                .as_mut()
                .ok_or_else(|| err("session keys unavailable"))?;
            let frame = keys.seal(&bytes).map_err(err)?;
            let mut out = Vec::new();
            frame.write_to(&mut out).map_err(err)?;
            self.grant_sent = true;
            self.hello = None;
            Ok(out)
        }
        pub fn seal_command(&mut self, command_json: &str) -> Result<Vec<u8>, JsValue> {
            if !self.confirmed || !self.pairing_sent {
                return Err(err("key confirmation and encrypted pairing proof required"));
            }
            let command = Command::from_json(command_json.as_bytes()).map_err(err)?;
            if self.approval.is_none() {
                return Err(err("host consent required"));
            }
            if self.require_grant && !self.grant_sent {
                return Err(err("coordinator grant required"));
            }
            if self.web_permission.is_some()
                && matches!(&command, Command::Text { .. } | Command::ViewFrame)
            {
                return Err(err("operation unavailable in Web mode"));
            }
            if let Command::Refresh { tools: Some(t), .. } = &command {
                if (t.exchange && (!self.exchange || self.web_permission.is_none()))
                    || (self.web_permission.is_some()
                        && (t.parcel.is_some() || t.clipboard.is_some())
                        && !t.exchange)
                {
                    return Err(err("host did not negotiate exchange"));
                }
            }
            check_outbound_scope(
                &command,
                self.approval.as_deref() == Some("view_and_control"),
                self.last_frame,
                self.next_input,
            )
            .map_err(|reason| err(reason.message()))?;
            let keys = self
                .keys
                .as_mut()
                .ok_or_else(|| err("no authenticated keys"))?;
            let frame = keys.seal(&command.to_json().map_err(err)?).map_err(err)?;
            let mut data = Vec::new();
            frame.write_to(&mut data).map_err(err)?;
            if matches!(
                command,
                Command::DesktopInput { .. }
                    | Command::Pointer { .. }
                    | Command::Click { .. }
                    | Command::Text { .. }
            ) {
                self.next_input = self
                    .next_input
                    .checked_add(1)
                    .ok_or_else(|| err("browser input counter exhausted"))?;
            }
            Ok(data)
        }
        pub fn open_response(&mut self, wire: &[u8]) -> Result<String, JsValue> {
            if !self.confirmed || !self.pairing_sent {
                return Err(err("key confirmation and encrypted pairing proof required"));
            }
            if self.require_grant && !self.grant_sent {
                return Err(err("host approval before signed grant is forbidden"));
            }
            let frame = decode_one(wire)?;
            let keys = self
                .keys
                .as_mut()
                .ok_or_else(|| err("no authenticated keys"))?;
            let clear = Zeroizing::new(keys.open(&frame).map_err(err)?);
            let command = Command::from_json(&clear).map_err(err)?;
            if self.approval.is_none() {
                match &command {
                    Command::Status { state } if state == "approved:view_only" => {
                        self.approval = Some("view_only".into());
                    }
                    Command::Status { state } if state == "approved:view_and_control" => {
                        self.approval = Some("view_and_control".into());
                    }
                    _ => return Err(err("unexpected response before host consent")),
                }
                if self
                    .web_permission
                    .is_some_and(|p| p != (self.approval.as_deref() == Some("view_and_control")))
                {
                    self.disconnect();
                    return Err(err("approval mismatch"));
                }
            }
            match &command {
                Command::Report {
                    screen,
                    pointer,
                    tools,
                    ..
                } => {
                    self.exchange = tools.as_ref().is_some_and(|t| t.exchange);
                    use aegis_wire::ScreenUpdate;
                    if *pointer && self.approval.as_deref() != Some("view_and_control") {
                        return Err(err("pointer escalation"));
                    }
                    if !pointer {
                        self.approval = Some("view_only".into())
                    }
                    match screen {
                        ScreenUpdate::Paused => self.last_frame = 0,
                        ScreenUpdate::Unchanged { base, index }
                        | ScreenUpdate::Image { base, index, .. }
                        | ScreenUpdate::Regions { base, index, .. } => {
                            if *index <= self.highest_frame
                                || (*base != 0 && *base != self.last_frame)
                            {
                                return Err(err("invalid image baseline"));
                            }
                            self.highest_frame = *index;
                            self.last_frame = *index;
                        }
                    }
                }
                Command::Frame { frame_index, .. } => {
                    if self.web_permission.is_some() || *frame_index <= self.highest_frame {
                        return Err(err("replayed or stale image index"));
                    }
                    self.last_frame = *frame_index;
                    self.highest_frame = *frame_index;
                }
                Command::Status { state } if state == "ended" => {
                    let output = String::from_utf8(command.to_json().map_err(err)?).map_err(err)?;
                    self.disconnect();
                    return Ok(output);
                }
                _ => {}
            }
            String::from_utf8(command.to_json().map_err(err)?).map_err(err)
        }
        pub fn disconnect(&mut self) {
            self.pairing_code.zeroize();
            self.keys = None;
            self.pending = None;
            self.hello = None;
            self.server = None;
            self.confirmed = false;
            self.confirmation_sent = false;
            self.pairing_sent = false;
            self.approval = None;
            self.grant_sent = false;
            self.exchange = false;
            self.last_frame = 0;
            self.next_input = 1;
        }
        pub fn authenticated(&self) -> bool {
            self.confirmed
                && self.pairing_sent
                && self.approval.is_some()
                && (!self.require_grant || self.grant_sent)
        }
        pub fn consent_level(&self) -> String {
            self.approval
                .clone()
                .unwrap_or_else(|| "not_approved".into())
        }
    }

    // Compiled by the WASM --all-targets gate. This type-checks the explicit
    // protected-array to &[u8] conversion without requiring a browser runner.
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn outbound_controls_require_approval_and_exact_frame_and_input() {
            let operations = [
                Command::Pointer {
                    x: 1,
                    y: 2,
                    frame_index: 9,
                    input_index: 7,
                    generation: 1,
                },
                Command::Click {
                    button: "left".into(),
                    frame_index: 9,
                    input_index: 7,
                    generation: 1,
                },
                Command::Text {
                    text: "hello".into(),
                    frame_index: 9,
                    input_index: 7,
                    generation: 1,
                },
            ];
            for command in &operations {
                assert_eq!(
                    check_outbound_scope(command, false, 9, 7),
                    Err(OutboundRejection::ControlNotApproved)
                );
                for (frame, input) in [(0, 7), (8, 7), (9, 6), (9, 8)] {
                    assert_eq!(
                        check_outbound_scope(command, true, frame, input),
                        Err(OutboundRejection::StaleFrameOrInput)
                    );
                }
                assert_eq!(check_outbound_scope(command, true, 9, 7), Ok(()));
            }
        }

        #[test]
        fn outbound_server_operations_stay_forbidden_and_safe_requests_work() {
            let forbidden = [
                Command::Frame {
                    width: 1,
                    height: 1,
                    frame_index: 1,
                    format: "png".into(),
                    data_base64: String::new(),
                },
                Command::Status {
                    state: "approved:view_and_control".into(),
                },
                Command::Error {
                    code: "test".into(),
                },
                Command::AuthorizationGrant {
                    signed_grant_json: "{}".into(),
                },
            ];
            for command in &forbidden {
                assert_eq!(
                    check_outbound_scope(command, true, 9, 7),
                    Err(OutboundRejection::ServerOnly)
                );
            }
            for command in [Command::Ping, Command::ViewFrame, Command::Stop] {
                assert_eq!(check_outbound_scope(&command, false, 0, 1), Ok(()));
            }
        }

        #[test]
        fn protected_pairing_proof_produces_an_exact_byte_slice() {
            let code = "ab".repeat(32);
            let binding = [7u8; 48];
            let protected: Zeroizing<[u8; 48]> =
                Zeroizing::new(pairing_proof(&code, &binding).unwrap());
            let bytes: &[u8] = &protected[..];
            assert_eq!(bytes.len(), 48);
            assert!(bytes.iter().any(|byte| *byte != 0));
        }
    }
}
