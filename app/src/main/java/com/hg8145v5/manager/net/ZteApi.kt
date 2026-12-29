package com.hg8145v5.manager.net

import okhttp3.ConnectionSpec
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * ZTE ZXHN H168N V3.5 (WE firmware): device list, block / unblock, restart. Everything else this
 * app does is specific to the Huawei and stays unavailable here.
 *
 * The page is often plain HTTP, but the password never travels as such: the router hands out a one-time
 * number and gets sha256(password + number). Over HTTP there is no certificate to recognise the router by,
 * so [seenCert] holds the model its login page announces.
 *
 * The router remembers which page is open and answers only for that one, so nothing may slip in
 * between opening a page and reading from it: every exchange holds the lock.
 */
class ZteApi(host: String, private val user: String, private val pass: String) : RouterApi(host, user, pass) {
    /** Some of these routers answer on http, some only on https with a self-signed certificate. */
    private var base = ""
    private var tlsCert: String? = null
    private var http = client(null)
    private val cookies = LinkedHashMap<String, String>()
    private var loggedIn = false
    private var redirect: String? = null
    private var trail = ""
    /** The number the router's own script puts in page addresses; it differs between firmwares. */
    private var pid = "1002"

    private var sockets: SocketFactory? = null
    /** The login page the probe just loaded, so signing in right after does not load it again. */
    private var fresh: Pair<Long, String>? = null

    override fun useSockets(sf: SocketFactory?) {
        super.useSockets(sf)
        if (sf === sockets) return
        sockets = sf; http = client(sf); base = ""; fresh = null
    }
    override fun hasSession() = loggedIn
    override fun clearSession() { loggedIn = false; if (fresh == null) cookies.clear() }

    // ---- requests ----
    private fun send(path: String, build: Request.Builder.() -> Unit = {}): String {
        trail = ""
        var url = base + path
        var body = exchange(url, build)
        // Followed by hand: the answer to a login is a redirect that carries the new session cookie,
        // and the page it leads to has to be asked for with that cookie.
        repeat(4) {
            val next = redirect ?: return body
            url = java.net.URL(java.net.URL(url), next).toString()
            if (!url.startsWith("$base/")) return "" // other scheme or host
            body = exchange(url) {}
        }
        return body
    }

    /** One request. Leaves where it redirects to in [redirect] and adds the status to [trail]. */
    private fun exchange(url: String, build: Request.Builder.() -> Unit): String {
        val req = Request.Builder().url(url).header("Referer", "$base/")
        if (cookies.isNotEmpty()) req.header("Cookie", cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
        req.apply(build)
        http.newCall(req.build()).execute().use { r ->
            r.headers("Set-Cookie").forEach { c ->
                val kv = c.substringBefore(';'); cookies[kv.substringBefore('=').trim()] = kv.substringAfter('=', "")
            }
            trail = (trail + " " + r.code).trim()
            redirect = if (r.code in 301..303 || r.code == 307) r.header("Location") else null
            return r.body?.string().orEmpty()
        }
    }

    /** Opens the front page on whichever scheme the router answers, and remembers it. */
    private fun front(): String {
        if (base.isNotEmpty()) return send("/")
        val tried = ArrayList<String>()
        val known = synchronized(schemes) { schemes[host] }
        val normal = http
        // short waits while looking: a closed port must not hold up the one that answers
        http = normal.newBuilder().connectTimeout(3, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS).build()
        try {
            for (scheme in listOf("http", "https").sortedByDescending { it == known }) {
                base = "$scheme://$host"
                try {
                    val html = send("/")
                    if (modelOf(html) != null) { synchronized(schemes) { schemes[host] = scheme }; return html }
                    tried += "$scheme $trail"
                } catch (e: Exception) { tried += "$scheme ${e.javaClass.simpleName}" }
            }
        } finally { http = normal }
        base = ""
        throw java.io.IOException(tried.joinToString(", "))
    }

    private fun identity(html: String): String? =
        modelOf(html)?.let { m -> "zte:$m" + (tlsCert?.takeIf { base.startsWith("https") }?.let { "#$it" } ?: "") }

    /** Not checked for an expired session: a page's own script may mention the login form. The data request after it is. */
    private fun page(lp: String): String = send("/getpage.lua?pid=$pid&nextpage=$lp")

    /** The firmware only answers a data request after the page it belongs to was opened. */
    @Synchronized private fun read(lp: String, data: String): List<Map<String, String>> {
        page(lp)
        return rows(alive(send("/common_page/$data")))
    }

    @Synchronized private fun write(lp: String, data: String, action: String, fields: List<Pair<String, String>>): WriteResult {
        val token = writeToken(page(lp)) ?: return WriteResult.Failed("no token")
        val body = (listOf("IF_ACTION" to action) + fields + ("_sessionTOKEN" to token))
            .joinToString("&") { "${it.first}=${it.second}" }
        val answer = alive(send("/common_page/$data") {
            header("Check", sha256(body))
            post(body.toByteArray().toRequestBody("application/x-www-form-urlencoded".toMediaType()))
        })
        val err = Regex("<IF_ERRORSTR>(.*?)</IF_ERRORSTR>").find(answer)?.groupValues?.get(1)?.trim()
        return if (err == "SUCC") WriteResult.Success else WriteResult.Failed(err ?: "no confirmation")
    }

    private fun alive(html: String): String {
        if (isLoginPage(html) || "SessionTimeout" in html) { loggedIn = false; throw SessionExpired() }
        return html
    }

    // ---- session ----
    @Synchronized override fun probeUp() = runCatching {
        val html = front()
        seenCert = identity(html) ?: return false
        if (isLoginPage(html)) fresh = System.currentTimeMillis() to html
        true
    }.getOrDefault(false)
    override fun productName() = seenCert?.removePrefix("zte:")?.substringBefore('#')

    @Synchronized override fun login(): Boolean {
        clearSession(); loginRejected = false; loginNote = "no answer"
        // the router locks the login page when attempts come too quickly
        synchronized(lastTry) {
            val wait = (lastTry[host] ?: 0L) + 10_000 - System.currentTimeMillis()
            if (wait in 1..10_000) Thread.sleep(wait)
        }
        val ready = fresh?.takeIf { System.currentTimeMillis() - it.first < 15_000 }?.second
        fresh = null
        val html = ready ?: try { front() } catch (e: Exception) { loginNote = "no answer: ${e.message}"; throw e }
        seenCert = identity(html)
        if (pinnedCert != null && pinnedCert != seenCert) { loginNote = "another router"; return false }
        val locked = Regex("""DiaplayLockTime\s*=\s*"?(\d+)""").find(html)?.groupValues?.get(1)?.toInt() ?: 0
        if (locked > 0) { loginNote = "locked, wait $locked s"; return false }

        pid = Regex("""getpage\.lua\?pid=(\d+)&nextpage="\s*\+""").find(html)?.groupValues?.get(1) ?: "1002"

        val nonce = send("/function_module/login_module/login_page/logintoken_lua.lua")
            .replace(Regex("<[^>]+>"), "").trim()
        if (nonce.isEmpty()) { loginNote = "no login token"; return false }
        val form = FormBody.Builder()
            .add("Username", user).add("Password", sha256(pass + nonce))
            .add("action", "login")
        // older firmware (EG1T2_TE) has no token in its login form
        if (formHasToken(html)) form.add("_sessionTOKEN", loginToken(html))
        synchronized(lastTry) { lastTry[host] = System.currentTimeMillis() }
        val answer = send("/") { post(form.build()) }
        val how = "HTTP $trail, cookies ${cookies.size}"
        // some firmwares keep the login form's names inside the main page, so ask for data before giving up
        val data = if (isLoginPage(answer)) runCatching { page("home_t.lp"); send("/common_page/home_wlanDevice_lua.lua") }.getOrDefault("") else ""
        loggedIn = answer.isNotBlank() &&
            (!isLoginPage(answer) || ("<ajax_response_xml_root" in data && "SessionTimeout" !in data))
        if (!loggedIn) {
            loginRejected = true
            loginNote = Regex("""login_err_msg\s*=\s*["']([^"']{1,80})""").find(answer)?.groupValues?.get(1)?.let(::unescape)
                ?: "ZTE, $how, ${html.length} > ${answer.length} B, page ${status(answer)}, pid $pid, data ${data.length} B"
        }
        return loggedIn
    }

    @Synchronized override fun logoutNow(): Boolean {
        val ok = runCatching {
            val form = FormBody.Builder().add("IF_LogOff", "1").add("sess_token", writeToken(send("/")).orEmpty()).build()
            send("/") { post(form) }
        }.isSuccess
        clearSession()
        return ok
    }

    // ---- reads ----
    @Synchronized override fun liveDevices(): List<Device> {
        page("home_t.lp")
        fun get(data: String) = alive(send("/common_page/$data"))
        val found = (devices(get("home_wlanDevice_lua.lua"), "WIFI") + devices(get("home_lanDevice_lua.lua"), "LAN"))
            .ifEmpty { devices(get("Query_AccessDevice_lua.lua?DeveiceType=ALL"), null) }
        return found.distinctBy { it.mac }.also { lastLive = it }
    }
    override fun getDevices() = liveDevices()

    /** How long the internet connection has been up. */
    override fun uptimeSeconds(): Long =
        read("Internet_AdminInternetStatus_DSL_t.lp", "Internet_Internet_lua.lua?TypeUplink=1&pageType=1")
            .firstNotNullOfOrNull { it["UpTime"]?.toLongOrNull() } ?: -1L

    // ---- block list ----
    private fun policies() = read(FILTER, POLICY).filter { "ACLPolicy" in it && "_InstID" in it }

    override fun filterReadable() = policies().firstOrNull()?.get("ACLPolicy").let { it == "Ban" || it == "Disabled" }

    override fun macFilterList() = read(FILTER, RULES).mapNotNull { r ->
        val mac = r["MACAddress"]?.uppercase()?.takeIf(MAC::matches) ?: return@mapNotNull null
        MacEntry(r["_InstID"].orEmpty(), mac, "")
    }

    @Synchronized override fun blockMac(mac: String, name: String): WriteResult {
        val key = mac.uppercase()
        if (!MAC.matches(key)) return WriteResult.Failed("bad address")
        // this router filters Wi-Fi only
        if (lastLive.ifEmpty { liveDevices() }.any { it.mac == key && it.conn == "LAN" }) return WriteResult.Failed("wired")
        val before = policies()
        when (before.firstOrNull()?.get("ACLPolicy")) {
            "Ban", "Disabled" -> {}
            "Allow" -> return WriteResult.Failed("whitelist")
            else -> return WriteResult.Failed("mode")
        }
        if (macFilterList().none { it.mac == key }) {
            val add = write(FILTER, RULES, "Apply",
                listOf("_InstID" to "-1", "MACAddress" to key.lowercase(), "Interface" to before[0].getValue("_InstID")))
            if (add !is WriteResult.Success) return add
        }
        if (before[0]["ACLPolicy"] != "Ban") {
            // the page posts every row, so the other networks are sent back exactly as they were
            val rows = before.flatMapIndexed { i, p ->
                listOf("_InstID_$i" to p.getValue("_InstID"), "ACLPolicy_$i" to if (i == 0) "Ban" else p.getValue("ACLPolicy"))
            }
            val set = write(FILTER, POLICY, "Apply", listOf("_InstNum" to "${before.size}") + rows)
            if (set !is WriteResult.Success) return set
        }
        val done = macFilterList().any { it.mac == key } && policies().firstOrNull()?.get("ACLPolicy") == "Ban"
        return if (done) WriteResult.Success else WriteResult.Failed("not applied")
    }

    @Synchronized override fun unblockMac(mac: String): WriteResult {
        val key = mac.uppercase()
        for (r in macFilterList().filter { it.mac == key }) {
            val del = write(FILTER, RULES, "Delete", listOf("_InstID" to r.domain))
            if (del !is WriteResult.Success) return del
        }
        return if (macFilterList().none { it.mac == key }) WriteResult.Success else WriteResult.Failed("not applied")
    }

    override fun reboot() = write("ManagDiag_DeviceManag_t.lp", "deviceManag_lua.lua", "Restart", emptyList()) is WriteResult.Success

    // ---- report: what this firmware's pages are made of ----
    /** Names of pages, fields and choices, without names, passwords or addresses. Only GET requests. */
    @Synchronized fun report(): String {
        val out = StringBuilder("${productName()} pid=$pid\n")
        val main = send("/")
        val known = LinkedHashSet(REPORT_PAGES)
        PAGE.findAll(main).forEach { known += it.value }
        val wanted = known.filter { p -> p in REPORT_PAGES || REPORT_MORE.containsMatchIn(p) }.take(22)
        out.append("all pages: ${known.joinToString(" ")}\n")
        for (lp in wanted) {
            val html = runCatching { page(lp) }.getOrElse { out.append("\n## $lp ${it.javaClass.simpleName}\n"); null } ?: continue
            out.append("\n## $lp HTTP $trail ${html.length} B\n")
            if (isLoginPage(html)) { out.append("login page\n"); continue }
            out.append(outline(html))
            DATA.findAll(html).map { entities(it.value) }.distinct().filterNot(RISKY::containsMatchIn).take(12).forEach { data ->
                val xml = runCatching { send("/common_page/$data") }.getOrDefault("")
                out.append("> $data HTTP $trail ${xml.length} B\n").append(shape(xml))
            }
        }
        return out.toString().take(60_000)
    }

    // ---- not available on this router ----
    override fun optic(): Pair<String, String>? = null
    override fun serialNumber(): String? = null
    override fun wanBytes(): Pair<Long, Long>? = null
    override fun deviceStats(): Map<String, DevStat> = emptyMap()
    override fun ssidList(): List<String> = emptyList()
    override fun wlanRadios(): List<WlanRadio> = emptyList()
    override fun downloadConfig(): String = throw UnsupportedOperationException("ZTE")
    override fun getPage(path: String): String = throw UnsupportedOperationException("ZTE")

    private fun client(sf: SocketFactory?): OkHttpClient {
        // self-signed, so the first certificate seen is the only one accepted from then on
        val trust = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("no certificate")
                val hash = MessageDigest.getInstance("SHA-256").digest(leaf.encoded).joinToString("") { "%02x".format(it) }
                if (tlsCert != null && tlsCert != hash) throw CertificateException("another router")
                tlsCert = hash
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(trust), SecureRandom()) }
        val anyTls = ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).allEnabledTlsVersions().allEnabledCipherSuites().build()
        val b = OkHttpClient.Builder().connectTimeout(8, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS)
            .sslSocketFactory(ssl.socketFactory, trust).hostnameVerifier(HostnameVerifier { _, _ -> true })
            .connectionSpecs(listOf(anyTls, ConnectionSpec.CLEARTEXT)) // old firmware speaks old TLS
            .followRedirects(false).followSslRedirects(false)
        if (sf != null) b.socketFactory(sf)
        return b.build()
    }

    companion object {
        private const val FILTER = "Localnet_WlanAdvanced_t.lp"
        private const val RULES = "Localnet_WlanAdvanced_MACFilterRule_lua.lua"
        private const val POLICY = "Localnet_WlanAdvanced_MACFilterACLPolicy_lua.lua"
        private val REPORT_PAGES = listOf("home_t.lp", "Localnet_WlanBasicUser_t.lp", "Localnet_WlanBasicAd_t.lp", FILTER,
            "Localnet_LocalnetStatusUser_t.lp", "Localnet_LocalnetStatusAd_t.lp", "Localnet_LanMgrIpv4_t.lp",
            "Internet_AdminInternetStatus_DSL_t.lp", "Internet_QoS_DownLimit_t.lp", "Internet_QoS_Basic_t.lp",
            "Internet_Dsl_t.lp", "ManagDiag_StatusManag_t.lp")
        private val REPORT_MORE = Regex("(?i)wlan|limit|speed|status|dns|traffic|internet_internet")
        private val PAGE = Regex("""\b\w+_t\.lp\b""")
        private val DATA = Regex("""\b\w+_lua\.lua(?:\?[\w=&;]*)?""")
        private val RISKY = Regex("(?i)reboot|restart|reset|restore|upgrade|backup|devicemanag|logoff|logintoken|diag")
        private val PRIVATE = Regex("(?i)key|pass|psk|pin|ssid|user|name|serial|alias|secret|addr|mac|token|account")

        /** Form fields with their choices, and the names of the page's own functions. */
        fun outline(html: String): String {
            val out = StringBuilder()
            fun attr(tag: String, a: String) = Regex("""\b$a\s*=\s*["']([^"']*)["']""").find(tag)?.groupValues?.get(1).orEmpty()
            Regex("(?is)<(input|select|textarea)\\b[^>]*>").findAll(html).forEach { m ->
                val tag = m.value; val id = attr(tag, "id").ifEmpty { attr(tag, "name") }
                if (id.isEmpty()) return@forEach
                out.append("- $id ${attr(tag, "type").ifEmpty { m.groupValues[1].lowercase() }}")
                if ("PostIgnore" in tag) out.append(" ignored")
                if (m.groupValues[1].equals("select", true)) {
                    val end = html.indexOf("</select>", m.range.last, true).takeIf { it > 0 } ?: m.range.last
                    out.append(" [${Regex("""(?i)<option[^>]*value\s*=\s*["']([^"']*)["']""").findAll(html.substring(m.range.last, end))
                        .take(20).joinToString("|") { kind(id, it.groupValues[1]) }}]")
                }
                out.append('\n')
            }
            val fns = Regex("""function\s+(\w+)""").findAll(html).map { it.groupValues[1] }.distinct().take(40).toList()
            if (fns.isNotEmpty()) out.append("functions: ${fns.joinToString(" ")}\n")
            return out.toString()
        }

        /** The objects and fields of a data answer, each value replaced by what kind of value it is. */
        fun shape(xml: String): String {
            val out = StringBuilder()
            val objs = Regex("(?s)<(OBJ_\\w+)>(.*?)</\\1>").findAll(xml).toList()
            if (objs.isEmpty()) out.append("  no objects${if ("SessionTimeout" in xml) ", SessionTimeout" else ""}\n")
            objs.forEach { o ->
                val rows = rows(o.groupValues[2])
                out.append("  ${o.groupValues[1]} x${rows.size}\n")
                rows.take(if (rows.any { "BeaconType" in it || "ACLPolicy" in it }) 8 else 1).forEach { r ->
                    out.append("    " + r.entries.joinToString(", ") { "${it.key}=${kind(it.key, it.value)}" } + "\n")
                }
            }
            return out.toString()
        }

        private fun kind(name: String, v: String): String = when {
            v.isEmpty() -> "''"
            name == "_InstID" && Regex("[A-Za-z0-9_.]{1,60}").matches(v) -> v
            PRIVATE.containsMatchIn(name) -> "text${v.length}"
            v.length <= 4 && v.all(Char::isDigit) -> v
            v.all(Char::isDigit) -> "num${v.length}"
            Regex("[A-Za-z][A-Za-z0-9_/-]{0,19}").matches(v) -> v
            else -> "text${v.length}"
        }

        private val MAC = Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}")
        private val lastTry = HashMap<String, Long>()

        /** Whether each address answered on http or https last time. */
        private val schemes = HashMap<String, String>()

        /** A client for the ZTE of this generation at [host], or null when something else answers there. */
        fun at(host: String, user: String, pass: String, sf: SocketFactory?): ZteApi? =
            ZteApi(host, user, pass).also { it.useSockets(sf) }.takeIf { it.probeUp() }

        fun modelOf(html: String): String? =
            if ("_sessionTmpToken" !in html && "logintoken_lua" !in html && "ZXHN" !in html) null
            else Regex("""ZXHN\s+[A-Z0-9]+(?:\s+V[0-9.]+)?""").find(entities(html))?.value?.trim() ?: "ZTE"

        /** What the page says it is: showloginPage, showWizardPage or showCommonPage; null on firmwares that do not say. */
        fun status(html: String): String? =
            Regex("""var\s+NowStatus\s*=\s*"((?:\\x[0-9a-fA-F]{2}|\w)+)"""").find(html)?.groupValues?.get(1)?.let(::unescape)

        fun isLoginPage(html: String) = status(html)?.let { it == "showloginPage" } ?: html.contains("Frm_Username", true)

        fun formHasToken(html: String) = Regex("""addParameter\("_sessionTOKEN"""").containsMatchIn(html)

        /** Some firmwares write their title as &#90;&#88;... */
        fun entities(s: String) = s.replace(Regex("""&#(\d{2,3});""")) { it.groupValues[1].toInt().toChar().toString() }

        fun unescape(s: String) = s.replace(Regex("""\\x([0-9a-fA-F]{2})""")) { it.groupValues[1].toInt(16).toChar().toString() }

        private val ASSIGN = Regex("""_sessionTmpToken\s*=\s*(["'])((?:\\x[0-9a-fA-F]{2}|\w)+)\1""")

        fun loginToken(html: String): String =
            Regex("""addParameter\("_sessionTOKEN",\s*"(\d+)"\)""").find(html)?.groupValues?.get(1)
                ?: ASSIGN.findAll(html).lastOrNull()?.groupValues?.get(2)?.let(::unescape).orEmpty()

        /** The page sets the token more than once; writes want the single-quoted one. */
        fun writeToken(html: String): String? {
            val all = ASSIGN.findAll(html).toList()
            return (all.firstOrNull { it.groupValues[1] == "'" } ?: all.lastOrNull())?.groupValues?.get(2)?.let(::unescape)
        }

        fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
            .joinToString("") { "%02x".format(it) }

        fun rows(xml: String): List<Map<String, String>> =
            Regex("<Instance>(.*?)</Instance>", RegexOption.DOT_MATCHES_ALL).findAll(xml).map { inst ->
                Regex("<ParaName>(.*?)</ParaName>\\s*<ParaValue>(.*?)</ParaValue>", RegexOption.DOT_MATCHES_ALL)
                    .findAll(inst.groupValues[1]).associate { it.groupValues[1].trim() to text(it.groupValues[2]) }
            }.toList()

        private fun text(s: String) = s
            .replace(Regex("&#(\\d{1,5});")) { it.groupValues[1].toInt().toChar().toString() }
            .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&").trim()

        /** @param conn how they are connected, or null to read it from each row */
        fun devices(xml: String, conn: String?): List<Device> = rows(xml).mapNotNull { m ->
            fun pick(vararg k: String) = k.firstNotNullOfOrNull { m[it]?.takeIf(String::isNotBlank) }.orEmpty()
            val mac = pick("MACAddress", "MacAddress", "MACAddr").uppercase()
            if (!MAC.matches(mac)) return@mapNotNull null
            val port = pick("InterfaceType", "AliasName", "InterfaceID", "AccessType")
            val wired = port.contains("LAN", true) && !port.contains("WLAN", true) || port.contains("ETH", true)
            Device(pick("HostName").ifEmpty { mac }, pick("IPAddress", "IPAddr"), mac, conn ?: if (wired) "LAN" else "WIFI", true)
        }
    }
}
