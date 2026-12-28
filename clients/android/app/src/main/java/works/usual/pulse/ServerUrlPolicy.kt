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
        val host = uri.host?.trim().orEmpty()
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
        if (!cleaned.contains('.') && !cleaned.contains(':')) return true
        parseIpLiteral(cleaned)?.let { return isLocalOrPrivateAddress(it) }
        return false
    }

    private fun looksLikePublicHttp(raw: String): Boolean {
        val normalized = normalize(raw)
        return try {
            val uri = parse(normalized)
            uri.scheme.equals("http", ignoreCase = true) &&
                !uri.host.isNullOrBlank() &&
                !isLocalOrPrivateHost(uri.host)
        } catch (_: Exception) {
            false
        }
    }

    private fun parse(url: String): URI = try {
        URI(url)
    } catch (_: Exception) {
        throw PulseApiException(0, INVALID_URL_MESSAGE)
    }

    private fun sameOrigin(base: URI, target: URI): Boolean {
        val baseHost = base.host?.lowercase().orEmpty()
        val targetHost = target.host?.lowercase().orEmpty()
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
        val looksLikeIp = candidate.all { it.isDigit() || it == '.' } || candidate.contains(':')
        if (!looksLikeIp) return null
        return try {
            InetAddress.getByName(candidate)
        } catch (_: UnknownHostException) {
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
