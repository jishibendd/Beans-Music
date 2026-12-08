import SwiftUI
import WebKit

/// 汽水音乐扫码登录：用汽水音乐 App 扫码确认，session 保存在本机。
struct QishuiLoginSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var api = QishuiMusicAPI.shared

    @State private var qr: QishuiMusicAPI.QRCode?
    @State private var statusText = "正在生成二维码…"
    @State private var failed = false
    @State private var pollTask: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 18) {
            Capsule()
                .fill(Color.beansComment.opacity(0.3))
                .frame(width: 38, height: 4)
                .padding(.top, 12)

            HStack {
                Text("登录汽水音乐")
                    .font(BeansFont.appFont(20, .bold))
                    .foregroundStyle(Color.beansLabel)
                Spacer()
                Button {
                    BeansHaptics.tap()
                    dismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 22))
                        .foregroundStyle(Color.beansComment)
                }
                .buttonStyle(GlassPressButtonStyle(scale: 0.9))
            }
            .padding(.horizontal, 24)

            if api.isLoggedIn {
                VStack(spacing: 14) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 44))
                        .foregroundStyle(Color.green)
                    Text("已登录：\(api.nickname)")
                        .font(BeansFont.appFont(15, .semibold))
                        .foregroundStyle(Color.beansLabel)
                    GlassButton(title: "退出登录", systemName: "rectangle.portrait.and.arrow.right") {
                        api.logout()
                        NotificationCenter.default.post(name: .beansQishuiLoginDidUpdate, object: nil)
                        startLogin()
                    }
                }
                .padding(.top, 30)
            } else {
                ZStack {
                    if let qr {
                        QRCodeView(text: qr.scanURL.absoluteString)
                    } else {
                        ProgressView()
                    }
                    if failed {
                        VStack(spacing: 10) {
                            Image(systemName: "arrow.clockwise.circle.fill")
                                .font(.system(size: 34))
                            GlassButton(title: "刷新二维码", systemName: "arrow.clockwise", prominent: true) {
                                startLogin()
                            }
                        }
                        .foregroundStyle(Color.beansLabel)
                        .frame(width: 210, height: 210)
                        .background(.black.opacity(0.55))
                        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                    }
                }
                .frame(width: 250, height: 250)
                .padding(18)
                .background { BeansSurface(shape: RoundedRectangle(cornerRadius: 30, style: .continuous)) }
                .clipShape(RoundedRectangle(cornerRadius: 30, style: .continuous))

                Text(statusText)
                    .font(BeansFont.appFont(13))
                    .foregroundStyle(failed ? Color.red.opacity(0.85) : Color.beansComment)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)

                Text("请使用汽水音乐 App 扫码并确认登录。登录后可使用汽水漫游和听歌模式。")
                    .font(BeansFont.appFont(11))
                    .foregroundStyle(Color.beansComment)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)
            }

            Spacer(minLength: 0)
        }
        .overlay {
            if let verification = api.verificationWebView {
                VStack(spacing: 0) {
                    HStack {
                        Text("安全验证")
                            .font(BeansFont.appFont(16, .bold))
                            .foregroundStyle(Color.beansLabel)
                        Spacer()
                        Button {
                            BeansHaptics.tap()
                            api.cancelVerification()
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 22))
                                .foregroundStyle(Color.beansComment)
                        }
                        .buttonStyle(GlassPressButtonStyle(scale: 0.9))
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                    QishuiVerificationWebView(webView: verification)
                }
                .background(Color.beansBackground)
            }
        }
        .onAppear { if !api.isLoggedIn { startLogin() } }
        .onDisappear {
            pollTask?.cancel()
            api.cancelLogin()
        }
    }

    private func startLogin() {
        pollTask?.cancel()
        failed = false
        qr = nil
        statusText = "正在生成二维码…"
        pollTask = Task { @MainActor in
            do {
                let code = try await api.qrCode()
                guard !Task.isCancelled else { return }
                qr = code
                statusText = "请使用汽水音乐 App 扫码"
                while !Task.isCancelled {
                    try await Task.sleep(nanoseconds: 2_000_000_000)
                    switch try await api.pollQRCode(token: code.token) {
                    case .waiting:
                        statusText = "请使用汽水音乐 App 扫码"
                    case .scanned, .processing:
                        statusText = "已扫码，请在手机上确认登录"
                    case .expired:
                        statusText = "二维码已过期，请刷新"
                        failed = true
                        return
                    case .confirmed:
                        statusText = "登录成功"
                        NotificationCenter.default.post(name: .beansQishuiLoginDidUpdate, object: nil)
                        ToastCenter.shared.show("汽水音乐登录成功")
                        try? await Task.sleep(nanoseconds: 600_000_000)
                        dismiss()
                        return
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                statusText = error.localizedDescription
                failed = true
            }
        }
    }
}

/// Hosts the passport session's verification WebView (2046 flow).
private struct QishuiVerificationWebView: UIViewRepresentable {
    let webView: WKWebView

    func makeUIView(context: Context) -> WKWebView { webView }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
