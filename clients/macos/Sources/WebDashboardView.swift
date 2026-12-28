import SwiftUI
import WebKit
import AppKit
struct WebDashboardView: View {
    @ObservedObject var vm: PulseViewModel
    @State private var webView: WKWebView?
    @State private var canGoBack = false
    @State private var canGoForward = false
    @State private var currentURL: URL?
    private var targetURL: URL? {
        guard let base = vm.effectiveBaseURL else { return nil }
        if let id = vm.selectedWebsiteId, !id.isEmpty { return base.appendingPathComponent("websites").appendingPathComponent(id) }
        return base
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button { webView?.goBack() } label: { Image(systemName: "chevron.left") }.disabled(!canGoBack)
                Button { webView?.goForward() } label: { Image(systemName: "chevron.right") }.disabled(!canGoForward)
                Button { webView?.reload() } label: { Image(systemName: "arrow.clockwise") }.disabled(webView == nil)
                Divider().frame(height: 16)
                Text((currentURL ?? targetURL)?.host ?? (currentURL ?? targetURL)?.absoluteString ?? "No URL").font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("Open in Browser") { if let url = currentURL ?? targetURL { NSWorkspace.shared.open(url) } }.disabled(currentURL == nil && targetURL == nil)
            }.padding(.horizontal, 12).padding(.vertical, 8).background(.regularMaterial)
            if let url = targetURL, let base = vm.effectiveBaseURL {
                DashboardWebView(url: url, allowedOrigin: base, webView: $webView, canGoBack: $canGoBack, canGoForward: $canGoForward, currentURL: $currentURL)
            } else {
                VStack(spacing: 12) { Image(systemName: "globe").font(.largeTitle).foregroundStyle(.secondary); Text("No server configured").font(.headline); Text("Sign in with a server URL to open the web dashboard.").foregroundStyle(.secondary) }.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onDisappear { clearWebSession() }
        .onChange(of: vm.isAuthenticated) { _, authenticated in
            if !authenticated { clearWebSession() }
        }
    }
    private func clearWebSession() {
        webView?.stopLoading()
        webView?.loadHTMLString("", baseURL: nil)
        let store = webView?.configuration.websiteDataStore ?? WKWebsiteDataStore.nonPersistent()
        store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast) {}
        webView = nil
        currentURL = nil
    }
}
private struct DashboardWebView: NSViewRepresentable {
    let url: URL
    let allowedOrigin: URL
    @Binding var webView: WKWebView?
    @Binding var canGoBack: Bool
    @Binding var canGoForward: Bool
    @Binding var currentURL: URL?
    func makeCoordinator() -> Coordinator { Coordinator(allowedOrigin: allowedOrigin) }
    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        context.coordinator.parent = self
        webView = view
        view.load(URLRequest(url: url))
        return view
    }
    func updateNSView(_ nsView: WKWebView, context: Context) {
        context.coordinator.parent = self
        context.coordinator.allowedOrigin = allowedOrigin
        if webView == nil { webView = nsView }
        if nsView.url != url { nsView.load(URLRequest(url: url)) }
        canGoBack = nsView.canGoBack; canGoForward = nsView.canGoForward; currentURL = nsView.url
    }
    static func dismantleNSView(_ nsView: WKWebView, coordinator: Coordinator) {
        nsView.stopLoading()
        nsView.configuration.websiteDataStore.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast) {}
    }
    @MainActor final class Coordinator: NSObject, WKNavigationDelegate {
        var parent: DashboardWebView?
        var allowedOrigin: URL
        init(allowedOrigin: URL) { self.allowedOrigin = allowedOrigin }
        private func sync(_ webView: WKWebView) { parent?.canGoBack = webView.canGoBack; parent?.canGoForward = webView.canGoForward; parent?.currentURL = webView.url }
        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let target = navigationAction.request.url, ServerURLPolicy.allowsNavigation(from: allowedOrigin, to: target) else {
                decisionHandler(.cancel)
                return
            }
            decisionHandler(.allow)
        }
        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { sync(webView) }
        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { sync(webView) }
        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { sync(webView) }
    }
}
