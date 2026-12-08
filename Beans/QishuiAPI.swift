import Foundation
import Combine

enum QishuiAPIError: LocalizedError {
    case invalidURL
    case invalidResponse
    case server(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "汽水音乐接口地址无效"
        case .invalidResponse: return "汽水音乐返回了无法识别的数据"
        case .server(let message): return message
        }
    }
}

struct QishuiPlaylistDetails {
    let playlist: Playlist?
    let songs: [Song]
}

/// Native Qishui facade. The old relay gateway (beans.qishui.apiBaseURL,
/// default author server) is gone; everything goes through
/// QishuiMusicAPI (QR login + signed PC requests, ported from Coda).
/// Public signatures match the relay client so call sites are unchanged.
final class QishuiAPI: ObservableObject {
    static let shared = QishuiAPI()
    private init() {}

    nonisolated static func stableID(_ value: String) -> Int { QishuiMusicAPI.stableID(value) }

    func searchSongs(
        keyword: String,
        limit: Int = 30,
        onPartialResults: (@MainActor ([Song]) -> Void)? = nil
    ) async throws -> [Song] {
        let trimmed = keyword.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let songs = try await QishuiMusicAPI.shared.searchSongs(keyword: trimmed, limit: min(max(limit, 1), 200))
        if let onPartialResults, !songs.isEmpty { await onPartialResults(songs) }
        return songs
    }

    func searchPlaylists(keyword: String, limit: Int = 30) async throws -> [Playlist] {
        let trimmed = keyword.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        return try await QishuiMusicAPI.shared.searchPlaylists(keyword: trimmed, limit: min(max(limit, 1), 50))
    }

    func searchArtists(keyword: String, limit: Int = 40) async throws -> [Artist] {
        let songs = try await searchSongs(keyword: keyword, limit: min(max(limit * 2, 40), 200))
        var result: [Artist] = []
        var seen = Set<String>()
        for song in songs {
            for name in splitArtists(song.artists) {
                let key = name.lowercased()
                guard !key.isEmpty, seen.insert(key).inserted else { continue }
                result.append(Artist(
                    id: "qishui-artist-\(QishuiMusicAPI.stableID(key))",
                    name: name, coverURL: song.coverURL, source: .qishui))
                if result.count >= limit { return result }
            }
        }
        return result
    }

    func searchAlbums(keyword: String, limit: Int = 40) async throws -> [Album] {
        let songs = try await searchSongs(keyword: keyword, limit: min(max(limit * 3, 80), 200))
        return albums(from: songs, limit: limit)
    }

    func recommendedPlaylists(limit: Int = 18) async throws -> [Playlist] {
        try await QishuiMusicAPI.shared.recommendedPlaylists(limit: min(max(limit, 1), 50))
    }

    func playlistDetails(
        id: String,
        count: Int = 1000,
        forceRefresh: Bool = false,
        onPartialSongs: (@MainActor ([Song]) -> Void)? = nil
    ) async throws -> QishuiPlaylistDetails {
        let songs = try await QishuiMusicAPI.shared.playlistSongs(id: id, limit: min(max(count, 1), 1000))
        if let onPartialSongs, !songs.isEmpty { await onPartialSongs(songs) }
        return QishuiPlaylistDetails(playlist: nil, songs: songs)
    }

    func playlistSongs(
        id: String,
        count: Int = 1000,
        forceRefresh: Bool = false,
        onPartialSongs: (@MainActor ([Song]) -> Void)? = nil
    ) async throws -> [Song] {
        try await playlistDetails(id: id, count: count, forceRefresh: forceRefresh,
                                  onPartialSongs: onPartialSongs).songs
    }

    func artistSongs(name: String, limit: Int = 300) async throws -> [Song] {
        let songs = try await searchSongs(keyword: name, limit: max(limit, 100))
        let matching = songs.filter { song in
            splitArtists(song.artists).contains {
                $0.localizedCaseInsensitiveContains(name) || name.localizedCaseInsensitiveContains($0)
            }
        }
        return Array((matching.isEmpty ? songs : matching).prefix(limit))
    }

    func artistAlbums(name: String, limit: Int = 60) async throws -> [Album] {
        albums(from: try await artistSongs(name: name, limit: max(limit * 4, 160)), limit: limit)
    }

    func albumSongs(album: Album, limit: Int = 300) async throws -> [Song] {
        let query = [album.artistName, album.name]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let songs = try await searchSongs(keyword: query.isEmpty ? album.name : query, limit: limit)
        let matching = songs.filter { $0.album == album.name }
        return Array((matching.isEmpty ? songs : matching).prefix(limit))
    }

    func playbackURL(for song: Song) async throws -> URL? {
        guard let identifier = song.qishuiID, !identifier.isEmpty else { return nil }
        return try await QishuiMusicAPI.shared.playbackURL(trackID: identifier)
    }

    func lyric(for song: Song) async throws -> String? {
        guard let identifier = song.qishuiID, !identifier.isEmpty else { return nil }
        return await QishuiMusicAPI.shared.lyric(trackID: identifier)
    }

    func comments(for song: Song, limit: Int = 30) async throws -> NetEaseAPI.SongCommentPage {
        guard let identifier = song.qishuiID, !identifier.isEmpty else {
            return NetEaseAPI.SongCommentPage(total: 0, hot: [], comments: [])
        }
        let comments = try await QishuiMusicAPI.shared.comments(trackID: identifier, limit: limit)
        return NetEaseAPI.SongCommentPage(total: comments.count, hot: [], comments: comments)
    }

    // MARK: - Helpers

    private func splitArtists(_ value: String) -> [String] {
        value.components(separatedBy: CharacterSet(charactersIn: "/、,，&"))
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private func albums(from songs: [Song], limit: Int) -> [Album] {
        var result: [Album] = []
        var seen = Set<String>()
        for song in songs where !song.album.isEmpty {
            let key = song.album.lowercased() + "|" + song.artists.lowercased()
            guard seen.insert(key).inserted else { continue }
            result.append(Album(
                id: "qishui-album-\(QishuiMusicAPI.stableID(key))",
                name: song.album, artistName: song.artists,
                coverURL: song.coverURL, source: .qishui))
            if result.count >= limit { break }
        }
        return result
    }
}
