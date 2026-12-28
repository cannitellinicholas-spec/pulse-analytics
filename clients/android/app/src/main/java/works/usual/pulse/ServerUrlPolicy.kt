package works.usual.pulse

import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException

/**
 * Transport policy for user-supplied Pulse server URLs.
 *
 * Public/internet hosts must use HTTPS. Cleartext HTTP is allowed only for
 * loopback, link-local, CGNAT (Tailscale), unique-local, RFC1918 LAN addresses,
 * mDNS `.local` names, and unqualified hostnames.
 *
 * Hostnames are classified from the URL itself and are never resolved, so a
 * public DNS name cannot bypass the HTTPS requirement by pointing at a LAN IP.
 */
object ServerUrlPolicy {
    const val PUBLIC_HTTP_MESSAGE =
        "Public servers must use HTTPS. HTTP is allowed only for localhost and private LAN addresses."
    const val INVALID_URL_MESSAGE =
        "Enter a valid server URL, for example https://analytics.example.com."

    data class Decision(
        val normalizedUrl: String,
        val cleartextLocal: Boolean,
        val warning: String? = null,
    )

    fun normalize(raw: String): String = PulseApiClient.normalizeBaseUrl(raw)

    fun evaluate(raw: String): Decision {
        val normalized = normalize(raw)
        if (normalized.isBlank()) {
            throw PulseApiException(0, INVALID_URL_MESSAGE)
        }
        val uri = parse(normalized)
        val scheme = uri.scheme?.lowercase().orEmpty()
        val host = hostOf(uri)
        if (host.isEmpty() || (scheme != "http" && scheme != "https")) {
            throw PulseApiException(0, INVALID_URL_MESSAGE)
        }
        if (scheme == "https") {
            return Decision(normalizedUrl = normalized, cleartextLocal = false)
        }
        if (!isLocalOrPrivateHost(host)) {
            throw PulseApiException(0, PUBLIC_HTTP_MESSAGE)
        }
        return Decision(
            normalizedUrl = normalized,
            cleartextLocal = true,
            warning = "This connection uses HTTP on a local or private address. Prefer HTTPS when the server supports it.",
        )
    }

    fun validate(raw: String): String = evaluate(raw).normalizedUrl

    fun warningFor(raw: String): String? = try {
        evaluate(raw).warning
    } catch (_: Exception) {
        if (looksLikePublicHttp(raw)) PUBLIC_HTTP_MESSAGE else null
    }

    fun isAllowedNavigation(baseUrl: String, targetUrl: String): Boolean {
        val base = try {
            parse(normalize(baseUrl))
        } catch (_: Exception) {
            return false
        }
        val target = try {
            parse(targetUrl)
        } catch (_: Exception) {
            return false
        }
        val targetScheme = target.scheme?.lowercase().orEmpty()
        if (targetScheme != "http" && targetScheme != "https") return false
        if (!sameOrigin(base, target)) return false
        return try {
            evaluate(targetUrl)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun isLocalOrPrivateHost(host: String): Boolean {
        val cleaned = host.trim().removePrefix("[").removeSuffix("]").lowercase()
        if (cleaned.isEmpty()) return false
        if (cleaned == "localhost" || cleaned.endsWith(".localhost")) return true
        if (cleaned == "ip6-localhost" || cleaned == "ip6-loopback") return true
        if (cleaned.endsWith(".local")) return true
        parseIpv4Alias(cleaned)?.let { return isLocalOrPrivateAddress(InetAddress.getByAddress(it)) }
        if (!cleaned.contains('.') && !cleaned.contains(':') && cleaned.any { !it.isDigit() }) return true
        parseIpLiteral(cleaned)?.let { return isLocalOrPrivateAddress(it) }
        return false
    }

    private fun looksLikePublicHttp(raw: String): Boolean {
        val normalized = normalize(raw)
        return try {
            val uri = parse(normalized)
            uri.scheme.equals("http", ignoreCase = true) &&
                hostOf(uri).isNotBlank() &&
                !isLocalOrPrivateHost(hostOf(uri))
        } catch (_: Exception) {
            false
        }
    }

    private fun parse(url: String): URI = try {
        URI(url)
    } catch (_: Exception) {
        throw PulseApiException(0, INVALID_URL_MESSAGE)
    }

    private fun hostOf(uri: URI): String {
        uri.host?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        val authority = uri.authority?.trim().orEmpty()
        if (authority.isEmpty()) return ""
        val hostPort = authority.substringAfter('@')
        return if (hostPort.startsWith("[")) {
            hostPort.substringAfter('[').substringBefore(']')
        } else {
            hostPort.substringBefore(':')
        }.trim()
    }

    private fun sameOrigin(base: URI, target: URI): Boolean {
        val baseHost = hostOf(base).lowercase()
        val targetHost = hostOf(target).lowercase()
        if (baseHost.isEmpty() || targetHost.isEmpty()) return false
        if (baseHost != targetHost) return false
        if ((base.scheme ?: "").lowercase() != (target.scheme ?: "").lowercase()) return false
        return effectivePort(base) == effectivePort(target)
    }

    private fun effectivePort(uri: URI): Int {
        if (uri.port != -1) return uri.port
        return if (uri.scheme.equals("https", ignoreCase = true)) 443 else 80
    }

    private fun parseIpLiteral(host: String): InetAddress? {
        val candidate = host.substringBefore('%')
        val looksLikeIp = candidate.contains('.') || candidate.contains(':')
        if (!looksLikeIp) return null
        return try {
            InetAddress.getByName(candidate)
        } catch (_: UnknownHostException) {
            null
        }
    }

    // Browsers and some stacks accept integer/hex/octal IPv4 aliases such as
    // 134744072 == 8.8.8.8. Classify those as addresses, not LAN hostnames.
    private fun parseIpv4Alias(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.isEmpty() || parts.size > 4) return null
        val numbers = parts.map { parseIpv4Part(it) ?: return null }
        val value = when (numbers.size) {
            1 -> numbers[0]
            2 -> {
                if (numbers[0] > 0xff || numbers[1] > 0xffffff) return null
                (numbers[0] shl 24) or numbers[1]
            }
            3 -> {
                if (numbers[0] > 0xff || numbers[1] > 0xff || numbers[2] > 0xffff) return null
                (numbers[0] shl 24) or (numbers[1] shl 16) or numbers[2]
            }
            4 -> {
                if (numbers.any { it > 0xff }) return null
                (numbers[0] shl 24) or (numbers[1] shl 16) or (numbers[2] shl 8) or numbers[3]
            }
            else -> return null
        }
        if (value !in 0..0xffffffffL) return null
        return byteArrayOf(
            ((value shr 24) and 0xff).toByte(),
            ((value shr 16) and 0xff).toByte(),
            ((value shr 8) and 0xff).toByte(),
            (value and 0xff).toByte(),
        )
    }

    private fun parseIpv4Part(part: String): Long? {
        if (part.isEmpty()) return null
        return try {
            when {
                part.startsWith("0x") -> part.substring(2).toLong(16)
                part.length > 1 && part.startsWith("0") && part.all { it in '0'..'7' } -> part.toLong(8)
                part.all { it.isDigit() } -> part.toLong(10)
                else -> null
            }
        } catch (_: NumberFormatException) {
            null
        }
    }

    private fun isLocalOrPrivateAddress(address: InetAddress): Boolean {
        if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
            address.isSiteLocalAddress
        ) {
            return true
        }
        val bytes = address.address
        if (bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xff
            val b1 = bytes[1].toInt() and 0xff
            // CGNAT 100.64.0.0/10, used by Tailscale and similar overlays.
            if (b0 == 100 && b1 in 64..127) return true
            // Benchmark/testing 198.18.0.0/15 is not treated as local.
            return false
        }
        if (bytes.size == 16) {
            val first = bytes[0].toInt() and 0xff
            // Unique local addresses fc00::/7
            if (first and 0xfe == 0xfc) return true
        }
        return false
    }
}
