import Foundation
import Security
import SwiftUI
import UniformTypeIdentifiers
import WebKit
import UIKit

@main
struct AegisAssistApp: App {
    var body: some Scene { WindowGroup { EnrollmentView() } }
}

struct Endpoint: Identifiable {
    let id = UUID()
    let url: URL
    let credential: URLCredential
    func allows(_ destination: URL) -> Bool {
        destination.scheme == "https" && destination.host?.lowercased() == url.host?.lowercased()
            && (destination.port ?? 443) == (url.port ?? 443)
            && destination.user == nil && destination.password == nil
            && ["/assist", "/assist/"].contains(destination.path) && destination.query == nil && destination.fragment == nil
    }

    static func parse(_ raw: String) -> URL? {
        guard var parts = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
              host.range(of: "^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$", options: .regularExpression) != nil,
              !host.hasSuffix("."), parts.user == nil, parts.password == nil,
              (1...65535).contains(parts.port ?? 443), parts.query == nil, parts.fragment == nil,
              ["", "/", "/assist", "/assist/"].contains(parts.percentEncodedPath) else { return nil }
        parts.scheme = "https"
        parts.path = "/assist/"
        return parts.url
    }
}

struct EnrollmentView: View {
    @AppStorage("hubAddress") private var lastHub = ""
    @State private var address = ""
    @State private var identityURL: URL?
    @State private var password = ""
    @State private var choosing = false
    @State private var endpoint: Endpoint?
    @State private var message = ""
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Label("AEGIS   /   ASSIST", systemImage: "display.2").font(.headline).foregroundColor(.blue)
                    Text("Use the private HTTPS address and client certificate issued by your support team.")
                        .foregroundStyle(.secondary)
                }
                Section("Private hub") {
                    TextField("https://assist.example.test:8443", text: $address)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Remember address") {
                        guard let url = Endpoint.parse(address) else { message = "Check the hub address."; return }
                        lastHub = url.absoluteString
                        message = "Address saved on this device."
                    }
                    Button("Forget saved address", role: .destructive) { lastHub = ""; address = ""; message = "" }
                }
                Section("Session identity") {
                    Button(identityURL?.lastPathComponent ?? "Select client PFX or P12") { choosing = true }
                    SecureField("Certificate password", text: $password)
                    Button("Open workspace", action: connect)
                        .disabled(identityURL == nil || password.isEmpty)
                }
                if !message.isEmpty {
                    Text(message).font(.callout).accessibilityLabel(message)
                }
                Section {
                    Button("Open in Safari") {
                        guard let url = Endpoint.parse(address) else { message = "Check the hub address."; return }
                        identityURL = nil; password = ""; openURL(url)
                    }
                    Text("Use Safari with your installed identity for file downloads or calls. Your hub’s CA must be trusted on this device.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Connect to a hub")
            .onAppear { if address.isEmpty { address = lastHub } }
            .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
                password = ""
                identityURL = try? result.get()
            }
            .fullScreenCover(item: $endpoint) { e in
                SessionView(endpoint: e) { endpoint = nil }
            }
        }
    }
    private func connect() {
        guard let url = Endpoint.parse(address), let file = identityURL else {
            message = "Enter the exact HTTPS origin and choose your client PFX."; return
        }
        let scoped = file.startAccessingSecurityScopedResource()
        defer {
            if scoped { file.stopAccessingSecurityScopedResource() }
            password = ""; identityURL = nil
        }
        guard let handle = try? FileHandle(forReadingFrom: file) else { message = "Cannot read the identity."; return }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: 1048577), data.count <= 1048576 else {
            message = "Select an identity no larger than 1 MiB."; return
        }
        var result: CFArray?
        let args = [kSecImportExportPassphrase as String: password] as CFDictionary
        guard SecPKCS12Import(data as CFData, args, &result) == errSecSuccess,
              let entries = result as? [[String: Any]], entries.count == 1,
              let item = entries[0][kSecImportItemIdentity as String],
              CFGetTypeID(item as CFTypeRef) == SecIdentityGetTypeID() else {
            message = "Check the identity and password."; return
        }
        let credential = URLCredential(identity: item as! SecIdentity, certificates: nil, persistence: .none)
        message = ""
        endpoint = Endpoint(url: url, credential: credential)
    }
}

private struct SessionView: View {
    let endpoint: Endpoint
    let close: () -> Void
    @StateObject private var controller = SessionController()
    @State private var confirming = false
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Close") { confirming = true }
                Spacer()
                Text(endpoint.url.host ?? "AEGIS").lineLimit(1).font(.headline)
                Spacer()
                Button("Print") { controller.printPreview() }
            }.padding()
            if !controller.message.isEmpty { Text(controller.message).font(.footnote).padding() }
            Workspace(endpoint: endpoint, controller: controller)
        }
        .confirmationDialog("End this session?", isPresented: $confirming) {
            Button("End and close", role: .destructive) { controller.shutdown(); close() }
        }
    }
}

private final class SessionController: NSObject, ObservableObject, WKNavigationDelegate {
    @Published var message = ""
    weak var web: WKWebView?
    var endpoint: Endpoint?

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url, navigationAction.targetFrame?.isMainFrame == true,
              endpoint?.allows(url) == true else { decisionHandler(.cancel);return }
        decisionHandler(.allow)
    }
    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
                 completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodClientCertificate else {
            completionHandler(.performDefaultHandling, nil);return
        }
        guard let e = endpoint, webView === web, challenge.previousFailureCount == 0,
              space.protocol == "https", space.host.lowercased() == e.url.host?.lowercased(),
              space.port == (e.url.port ?? 443) else {
            completionHandler(.cancelAuthenticationChallenge, nil);return
        }
        completionHandler(.useCredential, e.credential)
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        message = "Connection failed. Check the trusted CA, device certificate and network."
    }
    func printPreview() {
        guard let view = web else {return}
        view.evaluateJavaScript("(()=>{if(!document.getElementById('printDialog')?.open)return false;document.body.classList.add('printing');return true})()") { [weak self,weak view] value,_ in
            guard let view = view, value as? Bool == true else {self?.message = "Open a print preview first.";return}
            let printer = UIPrintInteractionController.shared
            printer.printFormatter = view.viewPrintFormatter()
            printer.present(animated: true) { _,_,_ in
                view.evaluateJavaScript("document.body.classList.remove('printing')", completionHandler: nil)
                printer.printFormatter = nil
            }
        }
    }
    func shutdown() {
        endpoint = nil
        web?.navigationDelegate = nil
        web?.stopLoading()
        web = nil
    }
}

private struct Workspace: UIViewRepresentable {
    let endpoint: Endpoint
    let controller: SessionController
    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.applicationNameForUserAgent = "AEGISiOS/61"
        config.allowsInlineMediaPlayback = true
        let view = WKWebView(frame: .zero, configuration: config)
        controller.endpoint = endpoint
        controller.web = view
        view.navigationDelegate = controller
        view.load(URLRequest(url: endpoint.url, cachePolicy: .reloadIgnoringLocalCacheData))
        return view
    }
    func updateUIView(_ view: WKWebView, context: Context) {}
}
