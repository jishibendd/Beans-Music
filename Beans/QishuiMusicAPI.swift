// Qishui （汽水音乐） native integration, ported from Coda's QishuiMusicAPI /
// QishuiPlayback / QishuiListeningScenes (AGPL-3.0-or-later; protocol
// reference SodaM f43a22b and libresoda 5edd2ff), adapted to Beans' Song
// model. QR login uses Coda's passport WebView signing
// (QishuiPassportSession): unsigned get_qrcode/check_qrconnect requests
// produce a token the mobile scanner rejects with 扫码通道异常. Remaining
// simplifications vs Coda: no quality-tier header verification, playback
// picks the best stream and decrypts it whole-file when encrypted.
import AVFoundation
import Combine
import CryptoKit
import Foundation
import WebKit

enum QishuiError: LocalizedError {
    case business(Int), invalidResponse, expiredLogin, previewOnly, encryptedAudio, unavailable, signerFailed
    case loginRejected(code: Int, detail: String)

    var errorDescription: String? {
        switch self {
        case .business(let code): return "汽水音乐请求被拒绝（\(code)），请检查登录状态或稍后重试"
        case .loginRejected(let code, let detail): return "汽水音乐登录未完成（\(code)）：\(detail)"
        case .invalidResponse: return "汽水音乐返回了无法识别的数据"
        case .expiredLogin: return "汽水音乐登录已过期，请重新扫码登录"
        case .previewOnly: return "汽水音乐当前仅返回试听片段，暂时无法播放完整歌曲"
        case .encryptedAudio: return "汽水音乐音频解密失败"
        case .unavailable: return "汽水音乐暂时无法播放这首歌"
        case .signerFailed: return "汽水音乐签名服务暂时不可用，请稍后重试"
        }
    }
}

/// One Qishui listening mode （听歌模式）, as shown on the Discover cards.
struct QishuiScene: Identifiable, Hashable {
    let title: String
    let mode: String
    let sceneID: Int?
    /// Playback rate applied when the mode starts (沉浸 0.8); nil = normal.
    let rate: Double?

    var id: String { mode }

    static let defaultRecommendation = Self(title: "默认", mode: "default", sceneID: nil, rate: nil)

    /// Built-in preference modes that need no scene id.
    static let preferences = [
        defaultRecommendation,
        Self(title: "熟悉模式", mode: "familiar", sceneID: nil, rate: nil),
        Self(title: "新鲜模式", mode: "fresh", sceneID: nil, rate: nil),
    ]

    /// The eight modes kept, in display order (same list as Coda).
    /// Scene ids for the server modes are filled in by `listeningScenes()`.
    static let keptTitles = ["默认", "失恋必听", "熟悉模式", "深夜 emo", "DJ 模式", "抖音漫游", "沉浸 0.8", "治愈"]
}

@MainActor
final class QishuiMusicAPI: ObservableObject {
    static let shared = QishuiMusicAPI()

    @Published private(set) var credentials: [String: String] = [:]
    /// Non-nil while a 2046 security verification must be shown to the user.
    @Published private(set) var verificationWebView: WKWebView?
    private var passportSession: QishuiPassportSession?
    private let credentialKey = "beans.qishui.session.v1"
    private let session: URLSession
    private var qrCookies: [String: [String: String]] = [:]
    private var qrExpiry: [String: Date] = [:]
    private var passportDeviceID = String(UInt64.random(in: 1_000_000_000_000_000...9_999_999_999_999_999))
    private var passportInstallID = String(UInt64.random(in: 100_000_000_000_000...999_999_999_999_999))
    private var passportPortraitID = UUID().uuidString.lowercased() + ".login"

    var userID: String { credentials["userid"] ?? "" }
    var nickname: String { credentials["nickname"] ?? "汽水音乐用户" }
    var isLoggedIn: Bool { !userID.isEmpty && Self.validSessionID(credentials["sessionid"] ?? "") }

    private init() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 20
        configuration.timeoutIntervalForResource = 60
        configuration.urlCache = nil
        configuration.httpShouldSetCookies = false
        session = URLSession(configuration: configuration)
        if let saved = UserDefaults.standard.dictionary(forKey: credentialKey) as? [String: String] {
            credentials = saved
        }
        restorePassportIdentity()
    }

    static func validSessionID(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 4096 && !value.contains { $0.isWhitespace || $0 == ";" || $0.asciiValue.map { $0 < 32 || $0 == 127 } == true }
    }

    func logout() {
        cancelLogin()
        credentials = [:]
        UserDefaults.standard.removeObject(forKey: credentialKey)
    }

    /// Ends any in-flight QR flow and its isolated passport WebView.
    func cancelLogin() {
        qrCookies = [:]
        qrExpiry = [:]
        verificationWebView = nil
        passportSession?.close()
        passportSession = nil
    }

    func cancelVerification() {
        passportSession?.cancelVerification()
        verificationWebView = nil
    }

    private func saveCredentials(_ value: [String: String]) {
        credentials = value
        UserDefaults.standard.set(value, forKey: credentialKey)
    }

    // MARK: - QR login

    struct QRCode { let token: String; let scanURL: URL; let expiresAt: Date }
    enum QRStatus { case waiting, scanned, processing, expired, confirmed }

    func qrCode() async throws -> QRCode {
        cancelLogin()
        restorePassportIdentity()
        let query = ["aid": "386088", "passport_jssdk_version": "2.4.13", "passport_jssdk_type": "normal",
                     "is_from_ttaccountsdk": "1", "next": "https://api.qishui.com", "need_logo": "false",
                     "need_short_url": "false", "is_new_login": "1"]
        let (body, cookie) = try await send(path: "/passport/web/get_qrcode/", query: query, cookie: "")
        let data = body["data"] as? [String: Any] ?? body
        let token = Self.string(data["token"])
        guard !token.isEmpty else { throw QishuiError.invalidResponse }
        let scanURL = try Self.scanLoginURL(indexURL: Self.string(data["qrcode_index_url"]))
        let expiry = Self.qrExpiration(data["expire_time"])
        qrCookies = [token: Self.cookieDictionary(cookie)]
        qrExpiry = [token: expiry]
        return QRCode(token: token, scanURL: scanURL, expiresAt: expiry)
    }

    func pollQRCode(token: String) async throws -> QRStatus {
        guard var cookies = qrCookies[token], let expiry = qrExpiry[token] else { return .expired }
        guard Date() < expiry else { qrCookies[token] = nil; return .expired }
        let query = ["aid": "386088", "passport_jssdk_version": "2.4.13", "passport_jssdk_type": "normal",
                     "is_from_ttaccountsdk": "1"]
        let form = ["token": token, "need_logo": "false", "need_short_url": "false", "is_frontier": "true",
                    "is_new_login": "1", "next": "https://api.qishui.com"]
        var (body, received) = try await send(path: "/passport/web/check_qrconnect/", query: query, form: form,
                                              cookie: Self.cookieHeader(cookies), validatesBusiness: false)
        if Int(Self.number((body["data"] as? [String: Any])?["error_code"] ?? body["error_code"])) == 2046 {
            // Extra security verification, completed by the user in the same
            // passport WebView/cookie jar as the QR flow (ported from Coda).
            cookies.merge(Self.cookieDictionary(received)) { _, new in new }
            qrCookies[token] = cookies
            qrExpiry[token] = Date().addingTimeInterval(600)
            var decision = body.merging(body["data"] as? [String: Any] ?? [:]) { _, data in data }
            decision["data"] = nil
            decision["verify_portrait_id"] = decision["verify_portrait_id"] ?? passportPortraitID
            let general = ["device_id": passportDeviceID, "install_id": passportInstallID,
                           "did": passportDeviceID, "iid": passportInstallID,
                           "device_platform": "PC", "version_code": "3.5.2"]
            if Self.string(decision["verify_from"]) == "verify_center" {
                var payload = decision
                payload["aid"] = "386088"
                payload["is_login"] = nil
                for (key, value) in general { payload[key] = value }
                let expanded = try await send(path: "/passport/safe/pack_verify_ways_data/",
                                              query: ["aid": "386088"],
                                              form: try Self.verificationParameters(payload, protectingIdentity: false),
                                              cookie: Self.cookieHeader(cookies))
                decision.merge(expanded.0["data"] as? [String: Any] ?? expanded.0) { _, value in value }
            }
            let business = try Self.verificationParameters(decision["biz_params"])
            guard let transport = passportSession else { throw QishuiPassportError.verificationUnavailable }
            verificationWebView = transport.verificationView
            defer { verificationWebView = nil }
            try await transport.verify(decision, generalParameters: general)
            var retryForm = form
            retryForm.merge(business) { old, _ in old }
            var retryQuery = query
            retryQuery["isResend"] = "true"
            (body, received) = try await send(path: "/passport/web/check_qrconnect/", query: retryQuery,
                                              form: retryForm, cookie: Self.cookieHeader(cookies),
                                              validatesBusiness: false)
            guard qrCookies[token] != nil else { return .expired }
        }
        let data = body["data"] as? [String: Any] ?? body
        let error = Int(Self.number(data["error_code"] ?? body["error_code"] ?? body["status_code"]))
        let status = Self.string(data["status"] ?? data["qr_status"] ?? body["status"]).lowercased()
        if ["expired", "cancelled", "canceled", "timeout", "-1"].contains(status) || [2, 10001].contains(error) {
            qrCookies[token] = nil
            return .expired
        }
        cookies.merge(Self.cookieDictionary(received)) { _, new in new }
        cookies.merge(Self.cookieDictionary(Self.string(data["session_cookie"]))) { _, new in new }
        qrCookies[token] = cookies
        if error != 0 {
            if error == 7 || error == 1049 { return .processing }
            qrCookies[token] = nil
            throw QishuiError.loginRejected(code: error, detail: "平台拒绝本次登录，请刷新二维码后重试")
        }
        switch status {
        case "new", "unscanned": return .waiting
        case "1", "scanned", "scaned": return .scanned
        case "confirmed", "3", "success", "confirm":
            guard let sessionID = cookies["sessionid"] ?? cookies["sessionid_ss"],
                  Self.validSessionID(sessionID) else { return .processing }
            let accountCookie = Self.cookieHeader(Self.accountCookies(cookies))
            let profile = try await profile(sessionID: sessionID, cookie: accountCookie)
            qrCookies[token] = nil
            passportSession?.close()
            passportSession = nil
            saveCredentials([
                "sessionid": sessionID,
                "userid": Self.string(profile["id"]),
                "nickname": Self.string(profile["nickname"] ?? profile["name"]),
                "cookie": accountCookie,
            ])
            return .confirmed
        default:
            throw QishuiError.invalidResponse
        }
    }

    func profile(sessionID: String, cookie: String? = nil) async throws -> [String: Any] {
        guard Self.validSessionID(sessionID) else { throw QishuiError.expiredLogin }
        let body = try await send(path: "/luna/pc/me", query: ["aid": "386088"],
                                  cookie: cookie ?? "sessionid=\(sessionID);").0
        let profile = body["my_info"] as? [String: Any] ?? body["user"] as? [String: Any] ?? body
        guard !Self.string(profile["id"]).isEmpty else { throw QishuiError.expiredLogin }
        return profile
    }

    static func verificationParameters(_ input: Any?, protectingIdentity: Bool = true) throws -> [String: String] {
        guard let input else { return [:] }
        let object: [String: Any]
        if let values = input as? [String: Any] { object = values }
        else if let text = input as? String {
            if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return [:] }
            if let data = text.data(using: .utf8), let values = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { object = values }
            else {
                guard text.contains("="), !text.trimmingCharacters(in: .whitespaces).hasPrefix("{") else { throw QishuiPassportError.invalidResponse }
                guard let items = URLComponents(string: "https://api.qishui.com/?" + text)?.queryItems, !items.isEmpty else { throw QishuiPassportError.invalidResponse }
                object = items.reduce(into: [:]) { $0[$1.name] = $1.value ?? "" }
            }
        } else { throw QishuiPassportError.invalidResponse }
        let protected: Set<String> = ["token", "aid", "cookie", "sessionid", "sessionid_ss", "next", "device_id", "did", "install_id", "iid", "mstoken", "account_sdk_source_info"]
        return try object.reduce(into: [:]) { result, entry in
            guard !protectingIdentity || !protected.contains(entry.key.lowercased()) else { return }
            if JSONSerialization.isValidJSONObject(entry.value) {
                result[entry.key] = String(decoding: try JSONSerialization.data(withJSONObject: entry.value), as: UTF8.self)
            } else { result[entry.key] = Self.string(entry.value) }
        }
    }

    private func restorePassportIdentity() {
        let defaults = UserDefaults.standard
        func digits(_ key: String, count: Int, fallback: String) -> String {
            let saved = defaults.string(forKey: key) ?? ""
            if saved.count == count, saved.allSatisfy(\.isNumber) { return saved }
            defaults.set(fallback, forKey: key)
            return fallback
        }
        passportDeviceID = digits("beans.qishui.passport.deviceID", count: 16, fallback: passportDeviceID)
        passportInstallID = digits("beans.qishui.passport.installID", count: 15, fallback: passportInstallID)
        if let value = defaults.string(forKey: "beans.qishui.passport.portraitID"),
           value.hasSuffix(".login"), UUID(uuidString: String(value.dropLast(6))) != nil {
            passportPortraitID = value
        } else {
            defaults.set(passportPortraitID, forKey: "beans.qishui.passport.portraitID")
        }
    }

    static func qrExpiration(_ value: Any?) -> Date {
        let expiry = number(value)
        return expiry > 1_000_000_000 ? Date(timeIntervalSince1970: expiry)
            : Date().addingTimeInterval(expiry > 0 ? min(expiry, 600) : 180)
    }

    /// The mobile Qishui scanner recognizes this PC login route.
    static func scanLoginURL(indexURL: String) throws -> URL {
        guard let source = URLComponents(string: indexURL), source.scheme == "https",
              source.host == "bff-pc.qishui.com",
              let token = source.queryItems?.first(where: { $0.name == "token" })?.value,
              !token.isEmpty else { throw QishuiError.invalidResponse }
        var destination = URLComponents()
        destination.scheme = "https"
        destination.host = "bff-pc.qishui.com"
        destination.path = "/light/invoke/scan_login"
        destination.queryItems = [.init(name: "token", value: token), .init(name: "os", value: "Windows"),
                                  .init(name: "computer_name", value: "Beans")]
        destination.percentEncodedQuery = destination.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let url = destination.url else { throw QishuiError.invalidResponse }
        return url
    }

    // MARK: - Listening scenes / roaming feed

    /// The eight kept modes with server scene ids resolved. Falls back to
    /// the built-in preference modes when the mode list cannot load.
    func listeningScenes() async throws -> [QishuiScene] {
        let body = try await signedPCPost(path: "/luna/pc/feed/mode", payload: [:])
        guard let blocks = body["feed_mode_block"] as? [[String: Any]] else {
            throw QishuiError.invalidResponse
        }
        var parsed: [QishuiScene] = []
        for entry in blocks.flatMap({ $0["feed_mode"] as? [[String: Any]] ?? [] }) {
            let entity = entry["entity"] as? [String: Any]
            let scene = entity?["feed_scene_mode"] as? [String: Any]
            let mode = Self.string(scene?["sub_queue_type"])
            let title = Self.string(entry["text"])
            guard let id = Int(Self.string(scene?["scene_mode_id"])), id >= 0,
                  !mode.isEmpty, !title.isEmpty else { continue }
            let candidate = QishuiScene(title: title, mode: mode, sceneID: id,
                                        rate: title.contains("沉浸") && title.contains("0.8") ? 0.8 : nil)
            if let index = parsed.firstIndex(where: { $0.mode == mode }) {
                if !parsed[index].title.contains("0.8"), title.contains("0.8") {
                    parsed[index] = candidate
                }
            } else {
                parsed.append(candidate)
            }
        }
        let order = ["default", "breakup", "familiar", "emo", "dj", "douyin_roam"]
        let titles = ["默认", "失恋必听", "熟悉模式", "深夜 emo", "DJ 模式", "抖音漫游", "沉浸 0.8", "治愈"]
        let all = QishuiScene.preferences + parsed
        let hasImmersion08 = all.contains { $0.title.contains("沉浸") && $0.title.contains("0.8") }
        func rank(of scene: QishuiScene) -> Int? {
            let key = scene.mode.hasPrefix("scene_mode_")
                ? String(scene.mode.dropFirst("scene_mode_".count)) : scene.mode
            if let index = order.firstIndex(of: key) { return index }
            if scene.title.contains("沉浸") {
                return (!hasImmersion08 || scene.title.contains("0.8")) ? 6 : nil
            }
            if key == "heal" { return 7 }
            return nil
        }
        return all
            .compactMap { scene in rank(of: scene).map { (rank: $0, scene: scene) } }
            .sorted { $0.rank < $1.rank }
            .map { entry in
                // Display titles are fixed; the server title may vary.
                QishuiScene(title: titles[entry.rank], mode: entry.scene.mode,
                            sceneID: entry.scene.sceneID,
                            rate: entry.rank == 6 ? 0.8 : nil)
            }
    }

    /// One page of roaming songs for a scene; tap-to-play entry point.
    func feedSongs(scene: QishuiScene, requestCount: Int = 1) async throws -> [Song] {
        var payload: [String: Any] = [
            "played_media": [[String: Any]](),
            "did_first_use_time": Int64(Date().timeIntervalSince1970),
            "is_first_request": requestCount == 1,
            "is_did_first_request": requestCount == 1,
            "feed_counts": ["mix_session_count": requestCount],
        ]
        if let id = scene.sceneID {
            payload["feed_preference"] = ["scene_mode_id": id]
        } else if scene.mode != QishuiScene.defaultRecommendation.mode {
            payload["feed_preference"] = ["preference_mode": scene.mode]
        }
        let body = try await signedPCPost(path: "/luna/pc/feed/song-tab", payload: payload)
        guard let items = body["items"] as? [[String: Any]] else { throw QishuiError.invalidResponse }
        var seen = Set<String>()
        return items.compactMap { Self.song(Self.trackEntity($0)) }
            .filter { seen.insert($0.qishuiID ?? "").inserted }
    }

    static func trackEntity(_ resource: [String: Any]) -> [String: Any]? {
        let entity = resource["entity"] as? [String: Any] ?? resource
        return (entity["track_wrapper"] as? [String: Any])?["track"] as? [String: Any] ?? entity["track"] as? [String: Any]
    }

    static func song(_ object: [String: Any]?) -> Song? {
        guard let object, !string(object["id"]).isEmpty else { return nil }
        let trackID = string(object["id"])
        let album = object["album"] as? [String: Any]
        let artistObjects = object["artists"] as? [[String: Any]] ?? []
        let names = artistObjects.map {
            string($0["name"] ?? $0["simple_display_name"] ?? ($0["user_info"] as? [String: Any])?["nickname"])
        }.filter { !$0.isEmpty }
        let cover = imageURL(album?["url_cover"] ?? album?["cover_url"] ?? object["url_cover"] ?? object["cover_url"])
        return Song(
            id: Self.stableID(trackID),
            name: string(object["name"]),
            artists: names.joined(separator: " / "),
            album: string(album?["name"]),
            coverURL: cover.isEmpty ? nil : URL(string: cover),
            duration: number(object["duration"] ?? object["duration_ms"]) / 1000,
            source: .qishui,
            qishuiID: trackID
        )
    }

    // MARK: - Playback

    private struct Stream {
        let url: String
        let bitrate: Int
        let size: Int
        let quality: String
        let format: String
        let playAuth: String

        /// Qishui gear rank: spatial 全景声 > jymaster 超清母带 >
        /// hi_res 录音室 > jyeffect 高清臻音 > lossless 无损 >
        /// highest > higher > medium. Unknown gears rank by bitrate
        /// below medium; a lossless format with no gear name counts
        /// as lossless.
        var rank: Int {
            let name = quality.lowercased().replacingOccurrences(of: "_", with: "")
            if name.contains("spatial") { return 8 }
            if name.contains("jymaster") { return 7 }
            if name.contains("hires") { return 6 }
            if name.contains("jyeffect") { return 5 }
            if name.contains("lossless") { return 4 }
            if name.contains("highest") { return 3 }
            if name.contains("higher") { return 2 }
            if name.contains("medium") { return 1 }
            let fmt = format.lowercased()
            if fmt.contains("flac") || fmt.contains("alac") || fmt.contains("ape") || fmt.contains("wav") { return 4 }
            if bitrate >= 256_000 { return 3 }
            if bitrate >= 160_000 { return 2 }
            return bitrate > 0 ? 1 : 0
        }
    }

    /// Resolve a playable URL (remote, or a decrypted local file).
    func playbackURL(trackID: String) async throws -> URL {
        let streams = try await playbackStreams(trackID: trackID)
        // Master-first, like the original: 全景声 > 超清母带 > 录音室 >
        // 高清臻音 > 无损 > 极高… No 极高 cap. Encrypted premium gears
        // are validated after decrypt (isPlayable in decrypt()); only a
        // stream that truly fails validation falls through to the next
        // gear. Dedupe identical URL+auth pairs (signed + web responses
        // often repeat the same stream) so a failure is not retried
        // verbatim several times before reaching a playable gear.
        var seen = Set<String>()
        let sorted = streams
            .sorted { ($0.rank, $0.bitrate, $0.size) > ($1.rank, $1.bitrate, $1.size) }
            .filter { seen.insert($0.url + "|" + $0.playAuth).inserted }
        var lastError: Error = QishuiError.unavailable
        for stream in sorted {
            do {
                if stream.playAuth.isEmpty {
                    guard let url = Self.mediaURL(stream.url) else { throw QishuiError.unavailable }
                    return url
                }
                return try await decrypt(stream, trackID: trackID)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private func playbackStreams(trackID: String) async throws -> [Stream] {
        var collected: [Stream] = []
        var lastError: Error = QishuiError.unavailable
        if isLoggedIn {
            do {
                let body = try await signedPCPost(path: "/luna/pc/track_v2", payload: [
                    "track_id": trackID, "media_type": "track",
                    "queue_type": "favorite_track_playlist", "scene_name": "library",
                ])
                collected += try Self.streams(in: body)
            } catch { lastError = error }
        }
        do {
            let body = try await send(path: "/luna/pc/track_v2", query: [
                "track_id": trackID, "media_type": "track", "aid": "386088",
                "device_platform": "web", "channel": "pc_web",
            ], cookie: nil, userAgent: Self.browserAgent).0
            collected += try Self.streams(in: body)
        } catch { lastError = error }
        guard !collected.isEmpty else { throw lastError }
        return collected
    }

    private static func streams(in body: [String: Any]) throws -> [Stream] {
        let seo = body["seo_track"] as? [String: Any]
        let track = [body["track"], body["track_info"], seo?["track"]]
            .compactMap { $0 as? [String: Any] }.first { !$0.isEmpty } ?? [:]
        let player = body["track_player"] as? [String: Any] ?? seo?["track_player"] as? [String: Any] ?? [:]
        let full = integer(number(track["duration"]))
        guard full > 0 else { throw QishuiError.unavailable }
        var model = player["video_model"]
        for _ in 0..<3 {
            guard let text = model as? String else { break }
            model = try? JSONSerialization.jsonObject(with: Data(text.utf8), options: .fragmentsAllowed)
        }
        var candidates: [Stream] = []
        var preview = false
        let range = track["playable_range"] as? [String: Any] ?? [:]
        let playableMS = number(range["duration"])
        let restricted = number(range["start"]) != 0 || (playableMS > 0 && playableMS < Double(full) - 1000)

        func collect(_ node: Any?, durationMS: Double, auth: String, depth: Int) {
            guard depth < 12 else { return }
            if let list = node as? [Any] {
                for entry in list { collect(entry, durationMS: durationMS, auth: auth, depth: depth + 1) }
                return
            }
            guard let entry = node as? [String: Any] else { return }
            let meta = entry["video_meta"] as? [String: Any] ?? [:]
            let encryption = entry["encrypt_info"] as? [String: Any] ?? entry["EncryptInfo"] as? [String: Any]
                ?? entry["encryptInfo"] as? [String: Any] ?? [:]
            let ownAuth = [entry["play_auth"], entry["PlayAuth"], entry["spade_a"], encryption["spade_a"],
                           encryption["SpadeA"], encryption["spadeA"], encryption["PlayAuth"], encryption["play_auth"]]
                .map(string).first { !$0.isEmpty } ?? auth
            let duration = number(entry["video_duration"] ?? entry["duration"] ?? entry["Duration"] ?? meta["duration"])
            let ms = duration > 0 ? (duration > 1000 ? duration : duration * 1000) : durationMS
            let addresses = ["main_url", "main_play_url", "MainPlayUrl", "MainUrl", "url",
                             "backup_url", "backup_play_url", "BackupPlayUrl", "BackupUrl", "backup_url_1"]
            if let url = addresses.lazy.compactMap({ mediaURL(string(entry[$0])) }).first {
                if restricted || (ms > 0 && ms < Double(full) - 1000) {
                    preview = true
                } else if ms > 0 {
                    let rawRate = [entry["bitrate"], entry["Bitrate"], entry["BitRate"], meta["bitrate"], meta["real_bitrate"]]
                        .lazy.map(number).first { $0 > 0 } ?? 0
                    let bitrate = rawRate > 0 && rawRate < 10_000 ? Int(rawRate * 1000) : Int(rawRate)
                    let quality = string(entry["quality"] ?? entry["Quality"] ?? entry["definition"]
                        ?? meta["quality"] ?? entry["gear_des_key"])
                    let formats = [entry["codec_type"], meta["codec_type"], entry["format"],
                                   entry["Format"], entry["vtype"], meta["format"]]
                        .map(string).map { $0.lowercased() }
                    let format = formats.first {
                        ["flac", "alac", "ape", "wav", "aac", "mp3", "m4a", "ogg", "opus"]
                            .contains(where: $0.contains)
                    } ?? formats.first { !$0.isEmpty } ?? ""
                    candidates.append(Stream(
                        url: url.absoluteString,
                        bitrate: bitrate,
                        size: integer(number(entry["size"] ?? entry["Size"] ?? entry["file_size"] ?? meta["size"])),
                        quality: quality,
                        format: format,
                        playAuth: ownAuth
                    ))
                }
            }
            for child in entry.values { collect(child, durationMS: ms, auth: ownAuth, depth: depth + 1) }
        }
        collect(model, durationMS: 0, auth: "", depth: 0)
        guard !candidates.isEmpty else { throw preview ? QishuiError.previewOnly : QishuiError.unavailable }
        return candidates
    }

    private func decrypt(_ stream: Stream, trackID: String) async throws -> URL {
        guard let url = Self.mediaURL(stream.url) else { throw QishuiError.unavailable }
        let key = try QishuiAudio.key(from: stream.playAuth)
        let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? ""
        let identity = [userID, trackID, path.isEmpty ? stream.url : path, stream.quality, stream.format, String(stream.size), key.base64EncodedString()]
        let identifier = SHA256.hash(data: try JSONEncoder().encode(identity))
            .map { String(format: "%02x", $0) }.joined()
        let destination = QishuiAudio.directory.appendingPathComponent(identifier).appendingPathExtension("m4a")
        if FileManager.default.fileExists(atPath: destination.path) {
            if await Self.isPlayable(destination) { return destination }
            try? FileManager.default.removeItem(at: destination)
        }
        var request = URLRequest(url: url)
        request.setValue(Self.browserAgent, forHTTPHeaderField: "User-Agent")
        let (download, response) = try await session.download(for: request)
        defer { try? FileManager.default.removeItem(at: download) }
        let count = (try? download.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard (response as? HTTPURLResponse)?.statusCode == 200, count > 0,
              count <= 256 * 1024 * 1024 else { throw QishuiError.unavailable }
        try await Task.detached(priority: .utility) {
            try QishuiAudio.decryptFile(download, to: destination, key: key)
        }.value
        // Decrypting without error does not prove AVPlayer can play the
        // result (premium gears especially). Verify, else drop the file
        // and let playbackURL fall through to the next stream.
        guard await Self.isPlayable(destination) else {
            try? FileManager.default.removeItem(at: destination)
            throw QishuiError.encryptedAudio
        }
        return destination
    }

    private static func isPlayable(_ url: URL) async -> Bool {
        let asset = AVURLAsset(url: url)
        guard let tracks = try? await asset.load(.tracks),
              tracks.contains(where: { $0.mediaType == .audio }),
              let duration = try? await asset.load(.duration),
              duration.seconds > 1 else { return false }
        return true
    }


    // MARK: - Search / playlists / comments (native, no relay)

    static func playlist(_ object: [String: Any]?) -> Playlist? {
        guard let object, !string(object["id"]).isEmpty else { return nil }
        let id = string(object["id"])
        let name = ["public_title", "title", "name"].lazy.map { string(object[$0]) }.first { !$0.isEmpty } ?? ""
        let cover = imageURL(object["url_cover"] ?? object["cover_url"])
        let owner = object["owner"] as? [String: Any]
        return Playlist(
            id: stableID(id), name: name,
            coverURL: cover.isEmpty ? nil : URL(string: cover),
            trackCount: Int(number(object["count_tracks"] ?? object["track_count"])),
            creatorName: string(owner?["nickname"] ?? owner?["name"]),
            source: .qishui, qishuiID: id)
    }

    private func searchObjects(entityType: String, keyword: String, limit: Int) async throws -> [[String: Any]] {
        var objects: [[String: Any]] = []
        var seen = Set<String>()
        var cursor = "0"
        var cursors = Set<String>()
        while objects.count < limit {
            guard cursors.count < 20, cursors.insert(cursor).inserted else { break }
            let body = try await signedPCRequest(path: "/luna/pc/search/\(entityType)",
                parameters: ["q": keyword, "cursor": cursor, "count": "20"])
            guard let groups = body["result_groups"] as? [[String: Any]] else {
                throw QishuiError.invalidResponse
            }
            for resource in groups.flatMap({ $0["data"] as? [[String: Any]] ?? [] }) {
                let entity = resource["entity"] as? [String: Any] ?? resource
                let object = entityType == "track" ? Self.trackEntity(resource) : entity[entityType] as? [String: Any]
                if let object, !Self.string(object["id"]).isEmpty,
                   seen.insert(Self.string(object["id"])).inserted { objects.append(object) }
            }
            let pagination = groups.first { Self.boolean($0["has_more"]) } ?? groups.first
            let next = Self.string(pagination?["next_cursor"] ?? body["next_cursor"] ?? body["cursor"])
            guard Self.boolean(pagination?["has_more"] ?? body["has_more"]),
                  !next.isEmpty, next != cursor else { break }
            cursor = next
        }
        return Array(objects.prefix(limit))
    }

    func searchSongs(keyword: String, limit: Int) async throws -> [Song] {
        try await searchObjects(entityType: "track", keyword: keyword, limit: limit)
            .compactMap { Self.song($0) }
    }

    func searchPlaylists(keyword: String, limit: Int) async throws -> [Playlist] {
        try await searchObjects(entityType: "playlist", keyword: keyword, limit: limit)
            .compactMap { Self.playlist($0) }
    }

    func recommendedPlaylists(limit: Int) async throws -> [Playlist] {
        let body = try await send(path: "/luna/pc/discover/mix", query: [
            "aid": "386088", "app_name": "luna_pc", "device_platform": "windows",
            "version_code": "30030000", "region": "cn",
        ], jsonPayload: [
            "block_type": "discover_playlist_mix", "sub_channel_id": 0,
            "exposure_radio_list": [UInt64](),
        ], cookie: "").0
        guard let blocks = body["inner_block"] as? [[String: Any]] else {
            throw QishuiError.invalidResponse
        }
        var seen = Set<String>()
        return Array(blocks.flatMap { $0["resources"] as? [[String: Any]] ?? [] }
            .compactMap { Self.playlist(($0["entity"] as? [String: Any])?["playlist"] as? [String: Any]) }
            .filter { seen.insert($0.qishuiID ?? "").inserted }
            .prefix(limit))
    }

    func playlistSongs(id: String, limit: Int) async throws -> [Song] {
        var cursor = ""
        var visited = Set<String>()
        var songs: [Song] = []
        var seen = Set<String>()
        while songs.count < limit {
            let body = try await send(path: "/luna/pc/playlist/detail", query: [
                "aid": "386088", "playlist_id": id, "cursor": cursor, "count": "50",
                "app_name": "luna_pc", "device_platform": "windows", "version_code": "30030000",
            ], cookie: nil, userAgent: "LunaPC/3.3.0(359450208)").0
            let data = body["data"] as? [String: Any] ?? body
            let resources = data["media_resources"] as? [[String: Any]] ?? []
            for resource in resources {
                if let song = Self.song(Self.trackEntity(resource)),
                   seen.insert(song.qishuiID ?? "").inserted { songs.append(song) }
            }
            let next = Self.string(data["next_cursor"])
            guard Self.boolean(data["has_more"]), !next.isEmpty, next != cursor,
                  visited.insert(next).inserted, visited.count < 40 else { break }
            cursor = next
        }
        return Array(songs.prefix(limit))
    }

    func comments(trackID: String, limit: Int) async throws -> [SongComment] {
        let body = try await send(path: "/luna/pc/comments", query: [
            "aid": "386088", "group_id": trackID, "group_type": "0",
            "count": String(min(max(limit, 1), 50)), "cursor": "",
            "sort_type": "hot", "image_strategy": "2",
        ], cookie: nil).0
        return (body["comments"] as? [[String: Any]] ?? []).compactMap { raw in
            let content = Self.string(raw["content"] ?? raw["text"])
            guard !content.isEmpty else { return nil }
            let user = raw["user"] as? [String: Any] ?? [:]
            let avatar = Self.imageURL(user["avatar_url"] ?? user["avatar"])
            let stamp = Self.number(raw["create_time"] ?? raw["timestamp"])
            return SongComment(
                id: Self.stableID(Self.string(raw["id"] ?? raw["comment_id"])),
                content: content,
                nickname: Self.string(user["nickname"] ?? user["name"]).isEmpty
                    ? "汽水用户" : Self.string(user["nickname"] ?? user["name"]),
                avatarURL: avatar.isEmpty ? nil : URL(string: avatar),
                time: Date(timeIntervalSince1970: stamp > 0 ? stamp : Date().timeIntervalSince1970),
                likedCount: Int(Self.number(raw["like_count"] ?? raw["digg_count"])),
                isHot: false)
        }
    }

    // MARK: - Lyrics

    /// Raw LRC text (word-timed KRC lines are flattened to line timing).
    /// The PC track endpoint often returns an empty lyric content; the
    /// public seo_track endpoint on the app host carries the actual
    /// lyrics (same fallback Coda uses), so try both.
    func lyric(trackID: String) async -> String? {
        if let body = try? await send(path: "/luna/pc/track_v2", query: [
            "track_id": trackID, "media_type": "track", "aid": "386088",
            "device_platform": "web", "channel": "pc_web",
        ], cookie: nil, userAgent: Self.browserAgent).0,
           let content = Self.lyricContent(in: body), !content.isEmpty {
            return Self.flattenKRC(content)
        }
        if let body = try? await send(host: "https://beta-luna.douyin.com",
                                      path: "/luna/h5/seo_track", query: [
            "track_id": trackID, "device_platform": "web",
        ], cookie: "", userAgent: Self.browserAgent).0,
           let content = Self.lyricContent(in: body), !content.isEmpty {
            return Self.flattenKRC(content)
        }
        return nil
    }

    private static func lyricContent(in body: [String: Any]) -> String? {
        let seo = body["seo_track"] as? [String: Any]
        let data = body["data"] as? [String: Any]
        let tracks = [body["track"], body["track_info"], seo?["track"], data?["track"]]
            .compactMap { $0 as? [String: Any] }
        let payloads = [body["lyric"], seo?["lyric"], data?["lyric"]]
            .compactMap { $0 as? [String: Any] }
            + tracks.compactMap { $0["lyric"] as? [String: Any] }
        for payload in payloads {
            if let content = payload["content"] as? String,
               !content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return content
            }
        }
        return nil
    }

    /// KRC lines look like `[startMS,durationMS]word<offset,duration,0>word…`;
    /// Beans' LyricParser wants `[mm:ss.xx]text`.
    static func flattenKRC(_ raw: String) -> String {
        if raw.contains("[00:") || raw.range(of: #"\[\d{2}:\d{2}"#, options: .regularExpression) != nil {
            return raw
        }
        var lines: [String] = []
        for line in raw.components(separatedBy: .newlines) {
            guard let close = line.firstIndex(of: "]"), line.hasPrefix("[") else { continue }
            let header = line[line.index(after: line.startIndex)..<close]
            let parts = header.split(separator: ",")
            guard let startMS = parts.first.flatMap({ Double($0) }) else { continue }
            var text = String(line[line.index(after: close)...])
            text = text.replacingOccurrences(of: #"<\d+,\d+,\d+>"#, with: "", options: .regularExpression)
                .trimmingCharacters(in: .whitespaces)
            let total = startMS / 1000
            let stamp = String(format: "[%02d:%05.2f]", Int(total) / 60, total.truncatingRemainder(dividingBy: 60))
            lines.append(stamp + text)
        }
        return lines.isEmpty ? raw : lines.joined(separator: "\n")
    }

    // MARK: - Signed PC requests

    private static let browserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
    // SodaM f43a22b's public default signer (crates/sodam-core/src/config.rs).
    private static let signerURL = URL(string: "http://103.236.75.83:8899/sign")!
    private static let signerToken = "b356ad402bc31ee9e5a99cfdbf41eaa39961a562251c3359"

    func signedPCPost(path: String, payload: [String: Any]) async throws -> [String: Any] {
        guard isLoggedIn else { throw QishuiError.expiredLogin }
        return try await signedPCRequest(path: path, payload: payload)
    }

    /// Signed PC request; nil payload = GET with parameters (anonymous search too).
    func signedPCRequest(path: String, parameters: [String: String] = [:],
                         payload: [String: Any]? = nil) async throws -> [String: Any] {
        let timestamp = Int64(Date().timeIntervalSince1970 * 1000)
        let device = String(timestamp)
        let query = [
            "aid": "386088", "app_name": "luna_pc", "region": "cn", "geo_region": "cn", "os_region": "cn",
            "sim_region": "", "device_id": device, "cdid": "", "iid": String(timestamp + 1),
            "version_name": "3.3.0", "version_code": "30030000", "channel": "official", "build_mode": "master",
            "network_carrier": "", "ac": "wifi", "tz_name": "Asia/Shanghai", "resolution": "",
            "device_platform": "windows", "device_type": "Windows", "os_version": "Windows 11",
            "fp": device,
        ].merging(parameters) { _, new in new }
        var components = URLComponents(string: "https://api.qishui.com" + path)!
        components.queryItems = query.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
        let bytes = try payload.map {
            try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys, .withoutEscapingSlashes])
        }
        let method = bytes == nil ? "GET" : "POST"
        var headers = [
            "User-Agent": "LunaPC/3.3.0(359450208)", "x-luna-background-type": "foreground",
            "x-luna-is-background-req": "0", "x-luna-is-local-user": "1",
        ]
        if let bytes {
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["X-SS-STUB"] = Insecure.MD5.hash(data: bytes).map { String(format: "%02X", $0) }.joined()
        }
        let cookie = Self.accountCookie(credentials)
        if !cookie.isEmpty { headers["Cookie"] = cookie }

        var sign = URLRequest(url: Self.signerURL, timeoutInterval: 10)
        sign.httpMethod = "POST"
        sign.setValue("application/json", forHTTPHeaderField: "Content-Type")
        sign.setValue("Bearer " + Self.signerToken, forHTTPHeaderField: "Authorization")
        sign.httpBody = try JSONSerialization.data(withJSONObject: [
            "url": components.url!.absoluteString, "method": method,
            "body": bytes.map { String(decoding: $0, as: UTF8.self) } ?? "",
            "headers": headers, "ts_ms": timestamp,
        ])
        let signed: Data, signerResponse: URLResponse
        do {
            (signed, signerResponse) = try await session.data(for: sign)
        } catch {
            throw QishuiError.signerFailed
        }
        guard let status = (signerResponse as? HTTPURLResponse)?.statusCode, (200..<300).contains(status),
              let signature = try? JSONSerialization.jsonObject(with: signed) as? [String: Any],
              signature["ok"] as? Bool != false else { throw QishuiError.signerFailed }
        let returned = (signature["headers"] as? [String: Any] ?? [:]).merging(signature) { first, _ in first }
        for key in ["x-helios", "x-medusa"] {
            guard let value = returned.first(where: { $0.key.lowercased() == key })?.value as? String,
                  !value.isEmpty, !value.contains(where: \.isNewline) else { throw QishuiError.signerFailed }
            headers[key] = value
        }
        for (field, name) in [("ms_token", "msToken"), ("a_bogus", "a_bogus")] {
            if let value = signature[field] as? String, !value.isEmpty {
                components.queryItems?.append(URLQueryItem(name: name, value: value))
            }
        }
        var request = URLRequest(url: components.url!)
        request.httpMethod = method
        request.httpBody = bytes
        request.allHTTPHeaderFields = headers
        let (data, response) = try await session.data(for: request)
        guard let status = (response as? HTTPURLResponse)?.statusCode, (200..<300).contains(status),
              !data.isEmpty else { throw QishuiError.signerFailed }
        guard let body = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw QishuiError.invalidResponse
        }
        try Self.validate(body)
        return body
    }

    // MARK: - Plain requests

    private func send(host: String = "https://api.qishui.com",
                      path: String, query: [String: String] = [:], form: [String: String]? = nil,
                      jsonPayload: [String: Any]? = nil,
                      cookie: String?, validatesBusiness: Bool = true,
                      userAgent: String? = nil) async throws -> ([String: Any], String) {
        let passport = QishuiPassportSession.supportsPath(path)
        var parameters = query
        if passport {
            parameters.merge([
                "aid": "386088", "passport_jssdk_version": "2.4.13", "passport_jssdk_type": "normal",
                "is_from_ttaccountsdk": "1", "language": "zh", "account_sdk_source": "web",
                "p_js_v": "2.4.13", "p_js_t": "pro", "p_zt": "3.3.5", "p_ver": "1.0.29", "p_bd": "1.0.0.41",
                "is_from_iesaccountsaas": "1", "request_host": "app%3A%2F%2Fresources", "is_new_login": "1",
                "device_platform": "PC", "version_code": "3.5.2",
                "device_id": passportDeviceID, "did": passportDeviceID,
                "install_id": passportInstallID, "iid": passportInstallID,
                "biz_trace_id": String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(8)),
            ]) { _, current in current }
        }
        var components = URLComponents(string: host + path)!
        components.queryItems = parameters.sorted { $0.key < $1.key }.map { .init(name: $0.key, value: $0.value) }
        var request = URLRequest(url: components.url!)
        request.setValue(userAgent ?? "LunaPC/3.0.0(290101097)", forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(cookie ?? (isLoggedIn ? Self.accountCookie(credentials) : ""), forHTTPHeaderField: "Cookie")
        if let jsonPayload {
            request.httpMethod = "POST"
            request.httpBody = try JSONSerialization.data(withJSONObject: jsonPayload)
            request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        }
        if let form {
            var encoded = URLComponents()
            encoded.queryItems = form.sorted { $0.key < $1.key }.map { .init(name: $0.key, value: $0.value) }
            request.httpMethod = "POST"
            request.httpBody = encoded.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        }
        if passport {
            request.setValue("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) SodaMusic/3.5.2 Chrome/136.0.7103.59 Electron/36.4.0 Safari/537.36",
                             forHTTPHeaderField: "User-Agent")
            request.setValue("application/json, text/javascript", forHTTPHeaderField: "Accept")
            request.setValue("app://resources/", forHTTPHeaderField: "Referer")
            request.setValue(passportPortraitID, forHTTPHeaderField: "X-Tt-Passport-Verify-Portrait")
            request.setValue(parameters["biz_trace_id"], forHTTPHeaderField: "X-Tt-Passport-Trace-Id")
            let trace = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            request.setValue("00-\(trace)-\(trace.prefix(16))-01", forHTTPHeaderField: "X-Tt-Trace-Id")
            let cookies = Self.cookieDictionary(cookie ?? "")
            request.setValue(cookies["passport_csrf_token"] ?? cookies["passport_csrf_token_default"],
                             forHTTPHeaderField: "X-Tt-Passport-Csrf-Token")
            if let body = request.httpBody {
                request.setValue(Insecure.MD5.hash(data: body).map { String(format: "%02X", $0) }.joined(),
                                 forHTTPHeaderField: "X-Ss-Stub")
            }
        }
        if passport {
            // Signed through the official passport SDK in an isolated WebView
            // (msToken + a_bogus + account_sdk_source_info). Plain unsigned
            // requests yield a QR token the scanner rejects （扫码通道异常）.
            let transport = passportSession ?? QishuiPassportSession()
            passportSession = transport
            let result = try await transport.send(request)
            if validatesBusiness { try Self.validate(result.body) }
            return (result.body, result.cookieHeader)
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw QishuiError.invalidResponse }
        if [401, 403].contains(http.statusCode) { throw QishuiError.expiredLogin }
        guard (200..<300).contains(http.statusCode) else { throw QishuiError.business(http.statusCode) }
        guard let body = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw QishuiError.invalidResponse
        }
        if validatesBusiness { try Self.validate(body) }
        let headers = http.allHeaderFields.reduce(into: [String: String]()) {
            $0[String(describing: $1.key)] = String(describing: $1.value)
        }
        let cookieHeader = HTTPCookie.cookies(withResponseHeaderFields: headers, for: request.url!)
            .map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
        return (body, cookieHeader)
    }

    // MARK: - Helpers

    /// Deterministic display id for 19-digit Qishui ids (hashValue is per-process).
    nonisolated static func stableID(_ value: String) -> Int {
        var hash: UInt64 = 1469598103934665603
        for byte in value.utf8 { hash = (hash ^ UInt64(byte)) &* 1099511628211 }
        return Int(hash % 2_000_000_000) + 1
    }

    static func boolean(_ value: Any?) -> Bool {
        if let b = value as? Bool { return b }
        if let n = value as? NSNumber { return n.boolValue }
        return ["1", "true", "yes"].contains((value as? String ?? "").lowercased())
    }

    static func validate(_ body: [String: Any]) throws {
        for name in ["status_code", "error_code"] {
            if let code = body[name], number(code) != 0 { throw QishuiError.business(Int(number(code))) }
        }
        if let data = body["data"] as? [String: Any], let code = data["error_code"], number(code) != 0 {
            throw QishuiError.business(Int(number(code)))
        }
    }

    static func string(_ value: Any?) -> String {
        value as? String ?? (value as? NSNumber)?.stringValue ?? ""
    }

    static func number(_ value: Any?) -> Double {
        (value as? NSNumber)?.doubleValue ?? Double(value as? String ?? "") ?? 0
    }

    private static func integer(_ value: Double) -> Int {
        guard value > 0, value < Double(Int.max) else { return 0 }
        return Int(value)
    }

    static func imageURL(_ value: Any?) -> String {
        if let text = value as? String { return text }
        guard let object = value as? [String: Any] else { return (value as? [String])?.first ?? "" }
        let uri = string(object["uri"])
        let template = string(object["template_prefix"])
        if !uri.isEmpty, !template.isEmpty, !uri.contains("://") {
            return "https://p3-luna.douyinpic.com/img/\(uri)~\(template)-resize:960:960.png"
        }
        if let urls = object["urls"] as? [String], let first = urls.first(where: { !$0.isEmpty }) {
            return uri.isEmpty || first.contains(uri) || !first.hasSuffix("/") ? first : first + uri
        }
        return string(object["url"] ?? object["uri"])
    }

    private static func mediaURL(_ address: String) -> URL? {
        guard let url = URL(string: address), url.scheme == "https", url.user == nil, url.password == nil,
              let host = url.host?.lowercased(),
              ["douyin.com", "qishui.com", "douyinvod.com", "bytedance.com", "bytedance.net", "bytecdn.cn",
               "bytecdntp.com", "snssdk.com", "byted.org", "bytevcloud.com"]
                .contains(where: { host == $0 || host.hasSuffix("." + $0) })
        else { return nil }
        return url
    }

    private static func cookieHeader(_ cookies: [String: String]) -> String {
        cookies.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: "; ")
    }

    private static func cookieDictionary(_ header: String) -> [String: String] {
        header.split(separator: ";").reduce(into: [:]) { result, part in
            let pair = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if pair.count == 2 { result[pair[0]] = pair[1] }
        }
    }

    private static func accountCookies(_ values: [String: String]) -> [String: String] {
        let allowed: Set<String> = ["sessionid", "sessionid_ss", "sid_guard", "sid_tt", "uid_tt", "uid_tt_ss",
                                    "ssid_ucp_v1", "session_tlb_tag", "passport_csrf_token", "passport_csrf_token_default"]
        return values.filter { allowed.contains($0.key) && validSessionID($0.value) }
    }

    static func accountCookie(_ credentials: [String: String]) -> String {
        let stored = accountCookies(cookieDictionary(credentials["cookie"] ?? ""))
        if !stored.isEmpty { return cookieHeader(stored) }
        return validSessionID(credentials["sessionid"] ?? "") ? "sessionid=\(credentials["sessionid"] ?? "");" : ""
    }
}
