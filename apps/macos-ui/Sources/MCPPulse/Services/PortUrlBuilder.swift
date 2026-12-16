import Darwin
import Foundation

/// Strictly validated, zero-auto-open browser URL builder for listening Dev Ports.
/// Maps loopback and wildcard local addresses to `http://` URLs with empty path/query/userinfo
/// and hides/rejects non-loopback LAN IPs or malformed/injection strings.
public enum PortUrlBuilder: Sendable {
    public static func url(forBindAddr bindAddr: String, rawPort: Int) -> URL? {
        guard (1...65535).contains(rawPort) else { return nil }
        return url(forBindAddr: bindAddr, port: UInt16(rawPort))
    }

    public static func url(forBindAddr bindAddr: String, port: UInt16) -> URL? {
        guard port >= 1 else { return nil }
        guard !bindAddr.isEmpty, bindAddr.utf8.count <= 64 else { return nil }

        // Strictly allow only IPv4/IPv6 address characters (rejects whitespace, path/query/userinfo/brackets/zone IDs).
        let isAllowedCharset = bindAddr.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) // 0-9
                || (b >= 0x41 && b <= 0x46) // A-F
                || (b >= 0x61 && b <= 0x66) // a-f
                || b == 0x2E // '.'
                || b == 0x3A // ':'
        }
        guard isAllowedCharset else { return nil }

        guard let mappedHost = mappedLoopbackHost(for: bindAddr) else {
            return nil
        }

        var components = URLComponents()
        components.scheme = "http"
        components.host = mappedHost
        components.port = Int(port)
        components.path = ""
        components.query = nil
        components.fragment = nil
        components.user = nil
        components.password = nil

        guard let url = components.url,
              url.scheme == "http",
              url.port == Int(port),
              url.path.isEmpty,
              url.query == nil,
              url.fragment == nil,
              url.user == nil,
              url.password == nil
        else {
            return nil
        }
        return url
    }

    private static func mappedLoopbackHost(for bindAddr: String) -> String? {
        var inAddr = in_addr()
        let isIPv4 = bindAddr.withCString { Darwin.inet_pton(AF_INET, $0, &inAddr) } == 1
        if isIPv4 {
            let hostOrder = UInt32(bigEndian: inAddr.s_addr)
            if hostOrder == 0 {
                return "127.0.0.1"
            }
            if (hostOrder & 0xFF00_0000) == 0x7F00_0000 {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                let ok = buf.withUnsafeMutableBufferPointer { ptr -> Bool in
                    guard let base = ptr.baseAddress else { return false }
                    return Darwin.inet_ntop(AF_INET, &inAddr, base, socklen_t(ptr.count)) != nil
                }
                guard ok else { return nil }
                let len = buf.firstIndex(of: 0) ?? buf.count
                let bytes = buf.prefix(len).map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
            return nil
        }

        var in6Addr = in6_addr()
        let isIPv6 = bindAddr.withCString { Darwin.inet_pton(AF_INET6, $0, &in6Addr) } == 1
        if isIPv6 {
            let bytes = withUnsafeBytes(of: &in6Addr) { Array($0) }
            guard bytes.count == 16 else { return nil }
            let isAllZeros = bytes.allSatisfy { $0 == 0 }
            let isLoopbackV6 = bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] == 1
            if isAllZeros || isLoopbackV6 {
                return "[::1]"
            }
            return nil
        }

        return nil
    }
}
