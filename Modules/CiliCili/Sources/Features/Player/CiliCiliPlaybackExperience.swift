import Foundation

enum CiliCiliPlaybackExperience: String, CaseIterable, Identifiable {
    case listen
    case watch = "video"

    // v2: default flipped from listen to watch; the old key may already hold
    // "listen" from the previous default, which left videos audio-only.
    static let storageKey = "beans.bilibili.experience.v2"
    static let defaultRawValue = CiliCiliPlaybackExperience.watch.rawValue

    var id: String { rawValue }

    var title: String {
        switch self {
        case .listen:
            return "听视频"
        case .watch:
            return "看视频"
        }
    }

    var playerContentMode: PlayerPlaybackContentMode {
        self == .listen ? .audioOnly : .video
    }

    static var current: Self {
        Self(rawValue: UserDefaults.standard.string(forKey: storageKey) ?? defaultRawValue) ?? .watch
    }
}
