//! A temporary helper-side tab for a single already-paired desktop. There is
//! no pairing, discovery, arbitrary input, file or clipboard API on this port.
//! The browser receives a single-use fragment, then an in-memory bearer key.
use super::lan_ui::Control;
use super::session_ui::fresh_frame;
use aegis_attended::Conversation;
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use eframe::egui::ColorImage;
use image::{
    codecs::png::{CompressionType, FilterType, PngEncoder},
    ExtendedColorType, ImageEncoder,
};
use rand_core::{OsRng, RngCore};
use std::{
    net::{Ipv4Addr, TcpListener},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
type Key = Zeroizing<String>;
type Check = Arc<dyn Fn() -> bool + Send + Sync>;
fn random_key() -> Key {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    Key::new(hex::encode(bytes.as_slice()))
}
struct Access {
    launch: Option<Key>,
    token: Key,
    expires: Instant,
    last_click: Option<Instant>,
}
type Rect = [usize; 4];
type History = std::collections::VecDeque<(u64, Vec<Rect>)>;
#[derive(Clone)]
struct Snapshot {
    // Rectangles only. No prior image or previous page content is retained.
    history: History,
    pixels: Arc<ColorImage>,
    frame: u64,
    revision: u64,
    stamp: Instant,
    deadline: Instant,
    pointer: bool,
}
struct Shared {
    authority: String,
    permit: Check,
    access: Mutex<Access>,
    image: Mutex<Option<Snapshot>>,
    commands: SyncSender<Control>,
    closed: AtomicBool,
    encoding: Arc<AtomicBool>,
}
impl Shared {
    fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && (self.permit)()
            && self.access.lock().is_ok_and(|a| Instant::now() < a.expires)
    }
    fn authorize(&self, headers: &HeaderMap, claim: bool) -> bool {
        if !self.live() || !same_origin(headers, &self.authority, true) {
            return false;
        }
        let Some(bearer) = one(headers, "authorization").and_then(|h| h.strip_prefix("Bearer "))
        else {
            return false;
        };
        let Ok(mut a) = self.access.lock() else {
            return false;
        };
        let expected = if claim {
            a.launch.as_deref()
        } else if a.launch.is_none() {
            Some(&*a.token)
        } else {
            None
        };
        if !expected.is_some_and(|key| bool::from(key.as_bytes().ct_eq(bearer.as_bytes()))) {
            return false;
        }
        if claim {
            a.launch = None
        }
        a.expires = Instant::now() + Duration::from_secs(12);
        true
    }
}
fn one<'a>(h: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut iter = h.get_all(key).iter();
    let v = iter.next()?.to_str().ok()?;
    iter.next().is_none().then_some(v)
}
fn same_origin(h: &HeaderMap, authority: &str, post: bool) -> bool {
    one(h, "host") == Some(authority)
        && (!post || one(h, "origin").is_some_and(|o| o.strip_prefix("http://") == Some(authority)))
}
fn protected(mut res: Response) -> Response {
    let h = res.headers_mut();
    for (k,v) in [("cache-control","no-store, max-age=0"),("referrer-policy","no-referrer"),("x-content-type-options","nosniff"),("x-frame-options","DENY"),("cross-origin-resource-policy","same-origin"),("cross-origin-opener-policy","same-origin"),("permissions-policy","camera=(), microphone=(), geolocation=(), display-capture=(), clipboard-read=(), clipboard-write=()")]{
        h.insert(k,v.parse().unwrap());
    }
    res
}
async fn home(State(s): State<Arc<Shared>>, h: HeaderMap) -> Response {
    if !same_origin(&h, &s.authority, false) || !s.live() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let nonce = random_key();
    let page = include_str!("../assets/browser.html").replace("__NONCE__", nonce.as_str());
    let mut res = axum::response::Html(page).into_response();
    let policy=format!("default-src 'none'; connect-src 'self'; style-src 'nonce-{0}'; script-src 'nonce-{0}'; img-src blob: data:; object-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",nonce.as_str());
    res.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, policy.parse().unwrap());
    protected(res)
}
async fn claim(State(s): State<Arc<Shared>>, h: HeaderMap) -> Response {
    if !s.authorize(&h, true) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match s.access.lock() {
        Ok(a) => protected(a.token.to_string().into_response()),
        Err(_) => StatusCode::GONE.into_response(),
    }
}
async fn detach(State(s): State<Arc<Shared>>, h: HeaderMap) -> StatusCode {
    if !s.authorize(&h, false) {
        return StatusCode::FORBIDDEN;
    }
    s.closed.store(true, Ordering::Release);
    StatusCode::NO_CONTENT
}
// The tab can poll at a different rate from the native viewer. Send a single
// compact PNG containing the current pixels of all regions changed since the
// revision it displayed. A missing link, resize or large patch gets a full PNG.
struct Strip {
    areas: Vec<Rect>,
    width: usize,
    height: usize,
}
impl Strip {
    fn plan(snap: &Snapshot, base: u64) -> Option<Self> {
        if base == 0 || base >= snap.revision {
            return None;
        }
        let [w, h] = snap.pixels.size;
        let start = snap.history.iter().position(|x| x.0 == base)?;
        let mut areas = Vec::new();
        let (mut width, mut height) = (0, 0usize);
        for (_, change) in snap.history.iter().skip(start) {
            for &area in change {
                if areas.contains(&area) {
                    continue;
                }
                let [x, y, rw, rh] = area;
                if areas.len() >= aegis_host_engine::REGION_LIMIT
                    || rw == 0
                    || rh == 0
                    || x.checked_add(rw)? > w
                    || y.checked_add(rh)? > h
                {
                    return None;
                }
                width = width.max(rw);
                height = height.checked_add(rh)?;
                if height > 8192 || width.checked_mul(height)? > w.checked_mul(h)? / 2 {
                    return None;
                }
                areas.push(area);
            }
        }
        (!areas.is_empty()).then_some(Self {
            areas,
            width,
            height,
        })
    }
}
fn encode_png(p: &ColorImage, strip: Option<&Strip>) -> Result<Vec<u8>, image::ImageError> {
    let mut png = Vec::new();
    let [width, height] = strip.map_or(p.size, |s| [s.width, s.height]);
    // PNG padding is zero-filled. Only read the selected source pixels.
    let mut raw = Zeroizing::new(Vec::with_capacity(width * height * 4));
    if let Some(strip) = strip {
        for &[x, y, w, h] in &strip.areas {
            for row in y..y + h {
                let at = row * p.size[0] + x;
                raw.extend(p.pixels[at..at + w].iter().flat_map(|v| v.to_array()));
                let end = raw.len() + (width - w) * 4;
                raw.resize(end, 0);
            }
        }
    } else {
        raw.extend(p.pixels.iter().flat_map(|v| v.to_array()));
    }
    PngEncoder::new_with_quality(&mut png, CompressionType::Fast, FilterType::Sub).write_image(
        &raw,
        width as u32,
        height as u32,
        ExtendedColorType::Rgba8,
    )?;
    Ok(png)
}
struct Busy(Arc<AtomicBool>);
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
async fn frame(State(s): State<Arc<Shared>>, h: HeaderMap) -> Response {
    if !s.authorize(&h, false) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let snapshot = s.image.lock().ok().and_then(|x| x.clone());
    let Some(snap) = snapshot else {
        return StatusCode::ACCEPTED.into_response();
    };
    if Instant::now() >= snap.deadline {
        return StatusCode::GONE.into_response();
    }
    if !fresh_frame(Instant::now(), Some(snap.stamp)) {
        return StatusCode::ACCEPTED.into_response();
    }
    let sent = one(&h, "x-aegis-image")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let mut regions = None;
    let mut res = if sent == snap.revision {
        StatusCode::NO_CONTENT.into_response()
    } else {
        if s.encoding.swap(true, Ordering::AcqRel) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        let busy = Busy(s.encoding.clone());
        let strip = Strip::plan(&snap, sent);
        if let Some(plan) = &strip {
            let Some(header) = serde_json::to_string(&plan.areas)
                .ok()
                .and_then(|v| v.parse::<axum::http::HeaderValue>().ok())
            else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            regions = Some(header)
        }
        let pixels = snap.pixels;
        let Ok(Ok(bytes)) = tokio::task::spawn_blocking(move || {
            let _busy = busy;
            encode_png(&pixels, strip.as_ref())
        })
        .await
        else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        if !s.live() || Instant::now() >= snap.deadline {
            return StatusCode::GONE.into_response();
        }
        if !fresh_frame(Instant::now(), Some(snap.stamp)) {
            return StatusCode::ACCEPTED.into_response();
        }
        ([(header::CONTENT_TYPE, "image/png")], bytes).into_response()
    };
    let h = res.headers_mut();
    h.insert("x-aegis-image", snap.revision.into());
    h.insert(
        "x-aegis-age",
        (snap.stamp.elapsed().as_millis() as u64).into(),
    );
    if let Some(areas) = regions {
        h.insert("x-aegis-regions", areas);
        h.insert("x-aegis-base", sent.into());
    }
    h.insert(
        "x-aegis-left",
        snap.deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .into(),
    );
    h.insert(
        "x-aegis-pointer",
        if snap.pointer { "1" } else { "0" }.parse().unwrap(),
    );
    protected(res)
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Click {
    revision: u64,
    x: u32,
    y: u32,
    right: bool,
}
async fn click(State(s): State<Arc<Shared>>, h: HeaderMap, Json(c): Json<Click>) -> StatusCode {
    if !s.authorize(&h, false) {
        return StatusCode::FORBIDDEN;
    }
    let Ok(image) = s.image.lock() else {
        return StatusCode::GONE;
    };
    let Some(active) = image.as_ref() else {
        return StatusCode::CONFLICT;
    };
    let now = Instant::now();
    if !active.pointer
        || active.revision != c.revision
        || now >= active.deadline
        || !fresh_frame(now, Some(active.stamp))
        || c.x as usize >= active.pixels.size[0]
        || c.y as usize >= active.pixels.size[1]
    {
        return StatusCode::CONFLICT;
    }
    let Ok(mut access) = s.access.lock() else {
        return StatusCode::GONE;
    };
    if access
        .last_click
        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(100))
    {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    if s.commands
        .try_send(Control::Click {
            queued: now,
            x: c.x as i32,
            y: c.y as i32,
            frame_index: active.frame,
            right: c.right,
            browser: true,
        })
        .is_err()
    {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    access.last_click = Some(now);
    StatusCode::ACCEPTED
}
fn app(s: Arc<Shared>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/claim", post(claim))
        .route("/frame", post(frame))
        .route("/click", post(click))
        .route("/close", post(detach))
        .layer(DefaultBodyLimit::max(256))
        .with_state(s)
}
pub(super) struct Tab {
    state: Arc<Shared>,
}
impl Tab {
    #[cfg(test)]
    pub(super) fn has_test_snapshot(&self) -> bool {
        self.state.image.lock().unwrap().is_some()
    }
    pub(super) fn launch(
        wire: Conversation,
        commands: SyncSender<Control>,
    ) -> Result<(Self, String), &'static str> {
        if !wire.peer_browser() {
            return Err("Ask the host to allow the browser first.");
        }
        wire.set_browser(true);
        let check = wire.clone();
        let opened = Self::serve(
            Arc::new(move || check.peer_browser() && check.local_browser()),
            commands,
        );
        if opened.is_err() {
            wire.set_browser(false)
        }
        opened
    }
    fn serve(permit: Check, commands: SyncSender<Control>) -> Result<(Self, String), &'static str> {
        let failed = "Cannot start a local tab. Continue in Full.";
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| failed)?;
        listener.set_nonblocking(true).map_err(|_| failed)?;
        let authority = listener.local_addr().map_err(|_| failed)?.to_string();
        let key = random_key();
        let url = format!("http://{authority}/#{}", key.as_str());
        let state = Arc::new(Shared {
            authority,
            commands,
            permit,
            image: Mutex::new(None),
            closed: AtomicBool::new(false),
            encoding: Arc::new(AtomicBool::new(false)),
            access: Mutex::new(Access {
                launch: Some(key),
                token: random_key(),
                expires: Instant::now() + Duration::from_secs(30),
                last_click: None,
            }),
        });
        let s = state.clone();
        std::thread::Builder::new().name("aegis-local-tab".into()).spawn(move||{
            if let Ok(rt)=tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build(){
                rt.block_on(async{
                    let Ok(local)=tokio::net::TcpListener::from_std(listener)else{return};
                    let router=app(s.clone());
                    tokio::select!{
                        _=async{let _=axum::serve(local,router).await;}=>{},
                        _=async{while s.live(){tokio::time::sleep(Duration::from_millis(60)).await}}=>{},
                    }
                });
            }
            s.closed.store(true,Ordering::Release);
        }).map_err(|_|failed)?;
        Ok((Self { state }, url))
    }
    pub(super) fn live(&self) -> bool {
        self.state.live()
    }
    #[cfg(test)]
    pub(super) fn publish(
        &self,
        pixels: &Arc<ColorImage>,
        frame: u64,
        stamp: Instant,
        deadline: Instant,
        pointer: bool,
    ) {
        self.publish_regions(pixels, frame, stamp, deadline, pointer, Vec::new());
    }
    pub(super) fn publish_regions(
        &self,
        pixels: &Arc<ColorImage>,
        frame: u64,
        stamp: Instant,
        deadline: Instant,
        pointer: bool,
        areas: Vec<Rect>,
    ) {
        if !self.live() {
            return;
        }
        if let Ok(mut old) = self.state.image.lock() {
            let mut history = History::new();
            let mut revision = frame;
            if let Some(previous) = old.take() {
                if Arc::ptr_eq(&previous.pixels, pixels) {
                    revision = previous.revision;
                    history = previous.history;
                } else if previous.frame.checked_add(1) == Some(frame)
                    && previous.pixels.size == pixels.size
                    && !areas.is_empty()
                    && areas.len() <= aegis_host_engine::REGION_LIMIT
                {
                    history = previous.history;
                    if history.len() >= 8 {
                        history.pop_front();
                    }
                    history.push_back((previous.revision, areas));
                }
            }
            *old = Some(Snapshot {
                pixels: pixels.clone(),
                revision,
                frame,
                stamp,
                deadline,
                pointer,
                history,
            });
        }
    }
}
impl Drop for Tab {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        if let Ok(mut old) = self.state.image.lock() {
            *old = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    fn headers(s: &Shared, key: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", s.authority.parse().unwrap());
        h.insert("origin", format!("http://{}", s.authority).parse().unwrap());
        h.insert("authorization", format!("Bearer {key}").parse().unwrap());
        h
    }
    fn fixture() -> (Tab, HeaderMap, mpsc::Receiver<Control>) {
        let (tx, rx) = mpsc::sync_channel(8);
        let (tab, url) = Tab::serve(Arc::new(|| true), tx).unwrap();
        let (key_start, secret) = url.split_once('#').unwrap();
        assert!(key_start.starts_with("http://127.0.0.1:"));
        let h = headers(&tab.state, secret);
        (tab, h, rx)
    }
    fn session(s: &Shared, first: &HeaderMap) -> HeaderMap {
        assert!(s.authorize(first, true));
        let key = s.access.lock().unwrap().token.clone();
        headers(s, &key)
    }
    #[test]
    fn launch_must_be_same_origin_single_use_and_short_lived() {
        let (tab, mut start, _) = fixture();
        let s = &tab.state;
        assert!(!s.authorize(&start, false));
        assert!(!s.authorize(&headers(s, "bad"), true));
        for k in ["host", "origin", "authorization"] {
            let mut bad = start.clone();
            bad.insert(k, "no".parse().unwrap());
            assert!(!s.authorize(&bad, true));
            bad.append(k, start[k].clone());
            assert!(!s.authorize(&bad, true));
        }
        let key = session(s, &start);
        assert!(!s.authorize(&start, true));
        start.remove("authorization");
        assert!(!s.authorize(&start, false));
        assert!(s.authorize(&key, false));
        s.access.lock().unwrap().expires = Instant::now();
        assert!(!s.authorize(&key, false));
    }
    #[tokio::test]
    async fn tab_sends_no_stale_or_unapproved_clicks() {
        let (tab, launch, rx) = fixture();
        let s = &tab.state;
        let h = session(s, &launch);
        let pixels = Arc::new(ColorImage::filled([16, 9], eframe::egui::Color32::WHITE));
        let deadline = Instant::now() + Duration::from_secs(30);
        let send = |revision, x, y| {
            click(
                State(s.clone()),
                h.clone(),
                Json(Click {
                    revision,
                    x,
                    y,
                    right: false,
                }),
            )
        };
        assert_eq!(send(1, 0, 0).await, StatusCode::CONFLICT);
        tab.publish(&pixels, 1, Instant::now(), deadline, false);
        assert_eq!(send(1, 0, 0).await, StatusCode::CONFLICT);
        tab.publish(
            &pixels,
            2,
            Instant::now() - Duration::from_secs(2),
            deadline,
            true,
        );
        assert_eq!(send(1, 0, 0).await, StatusCode::CONFLICT);
        assert_eq!(
            frame(State(s.clone()), h.clone()).await.status(),
            StatusCode::ACCEPTED
        );
        tab.publish(&pixels, 3, Instant::now(), deadline, true);
        for (r, x, y) in [(0, 1, 1), (1, 16, 0), (1, 15, 9), (99, 0, 0)] {
            assert_eq!(send(r, x, y).await, StatusCode::CONFLICT)
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(send(1, 15, 8).await, StatusCode::ACCEPTED);
        assert!(matches!(
            rx.try_recv(),
            Ok(Control::Click {
                frame_index: 3,
                browser: true,
                x: 15,
                y: 8,
                ..
            })
        ));
        assert_eq!(send(1, 15, 8).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            detach(State(s.clone()), h.clone()).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(send(1, 1, 1).await, StatusCode::FORBIDDEN);
    }
    #[tokio::test]
    async fn tab_packs_skipped_regions_and_falls_back_for_a_missing_base() {
        let (tab, h, _) = fixture();
        let s = tab.state.clone();
        let mut key = session(&s, &h);
        let end = Instant::now() + Duration::from_secs(20);
        let mut img = Arc::new(ColorImage::filled([101, 70], eframe::egui::Color32::WHITE));
        tab.publish(&img, 1, Instant::now(), end, false);
        Arc::make_mut(&mut img).pixels[0] = eframe::egui::Color32::RED;
        tab.publish_regions(&img, 2, Instant::now(), end, false, vec![[0, 0, 2, 1]]);
        tab.publish(&img, 3, Instant::now(), end, false);
        Arc::make_mut(&mut img).pixels[69 * 101 + 100] = eframe::egui::Color32::BLUE;
        tab.publish_regions(&img, 4, Instant::now(), end, false, vec![[100, 69, 1, 1]]);
        key.insert("x-aegis-image", "1".parse().unwrap());
        let r = frame(State(s.clone()), key.clone()).await;
        assert_eq!(r.headers()["x-aegis-image"], "4");
        assert_eq!(r.headers()["x-aegis-base"], "1");
        assert_eq!(r.headers()["x-aegis-regions"], "[[0,0,2,1],[100,69,1,1]]");
        let bytes = axum::body::to_bytes(r.into_body(), 500).await.unwrap();
        let rgb = image::load_from_memory(&bytes).unwrap().to_rgba8();
        assert_eq!(rgb.dimensions(), (2, 2));
        assert_eq!(rgb.get_pixel(0, 0).0, [255, 0, 0, 255]);
        assert_eq!(rgb.get_pixel(0, 1).0, [0, 0, 255, 255]);
        assert_eq!(rgb.get_pixel(1, 1).0, [0, 0, 0, 0]);
        for base in ["0", "3", "98"] {
            key.insert("x-aegis-image", base.parse().unwrap());
            let r = frame(State(s.clone()), key.clone()).await;
            assert!(!r.headers().contains_key("x-aegis-regions"));
            let raw = axum::body::to_bytes(r.into_body(), 50000).await.unwrap();
            assert_eq!(image::load_from_memory(&raw).unwrap().width(), 101);
        }
        for i in 5..=14 {
            Arc::make_mut(&mut img).pixels[0] = eframe::egui::Color32::GRAY;
            tab.publish_regions(&img, i, Instant::now(), end, false, vec![[0, 0, 1, 1]]);
        }
        let snap = s.image.lock().unwrap().clone().unwrap();
        assert_eq!(snap.history.len(), 8);
        assert!(Strip::plan(&snap, 1).is_none());
        assert_eq!(Strip::plan(&snap, 12).unwrap().areas.len(), 1);
        tab.publish_regions(
            &Arc::new((*img).clone()),
            21,
            Instant::now(),
            end,
            false,
            vec![[0, 0, 1, 1]],
        );
        assert!(s.image.lock().unwrap().as_ref().unwrap().history.is_empty());
    }
    #[tokio::test]
    async fn tab_serves_full_png_then_unchanged_and_revokes() {
        let granted = Arc::new(AtomicBool::new(true));
        let enabled = granted.clone();
        let (tx, _) = mpsc::sync_channel(1);
        let (tab, url) = Tab::serve(Arc::new(move || enabled.load(Ordering::Acquire)), tx).unwrap();
        let s = tab.state.clone();
        let h = headers(&s, url.split_once('#').unwrap().1);
        let page = home(State(s.clone()), h.clone()).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()["x-frame-options"], "DENY");
        assert!(page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        let mut key = session(&s, &h);
        let image = Arc::new(ColorImage::filled(
            [160, 90],
            eframe::egui::Color32::from_rgb(8, 79, 68),
        ));
        tab.publish(
            &image,
            13,
            Instant::now(),
            Instant::now() + Duration::from_secs(30),
            false,
        );
        let r = frame(State(s.clone()), key.clone()).await;
        assert_eq!(r.headers()["x-aegis-pointer"], "0");
        assert_eq!(r.headers()["cache-control"], "no-store, max-age=0");
        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024)
            .await
            .unwrap();
        let png = image::load_from_memory(&bytes).unwrap().to_rgb8();
        assert_eq!(png.get_pixel(0, 0).0, [8, 79, 68]);
        key.insert("x-aegis-image", "13".parse().unwrap());
        assert_eq!(
            frame(State(s.clone()), key.clone()).await.status(),
            StatusCode::NO_CONTENT
        );
        granted.store(false, Ordering::Release);
        assert_eq!(
            frame(State(s.clone()), key).await.status(),
            StatusCode::FORBIDDEN
        );
    }
}
