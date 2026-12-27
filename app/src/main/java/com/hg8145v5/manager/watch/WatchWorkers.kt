package com.hg8145v5.manager.watch

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.hg8145v5.manager.data.CredStore
import com.hg8145v5.manager.data.RouterBook
import com.hg8145v5.manager.data.StatsStore
import com.hg8145v5.manager.net.RouterApi
import com.hg8145v5.manager.net.WifiLan
import com.hg8145v5.manager.net.WriteResult
import com.hg8145v5.manager.net.wifiLan
import com.hg8145v5.manager.ui.tr
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Set while the app is on screen: it polls the router itself, a second login would only get in its way. */
object AppVisible { @Volatile var now = false }

private class Home(val api: RouterApi, val lan: WifiLan, val store: WatchStore)

/** The saved router the phone is connected to right now, logged in. */
private fun openAnyHome(ctx: Context): Home? {
    val book = RouterBook(ctx)
    // two routers that look identical from outside: only the current one may be tried
    val tried = HashSet<Pair<String, String?>>()
    return book.all().sortedByDescending { it.id == book.current }.firstNotNullOfOrNull {
        val store = WatchStore(ctx, it.id)
        if (tried.add(it.ip to store.certPin)) openHome(ctx, store) else null
    }
}

/**
 * Log in to the home router, or null when this is not it. The password is only sent after the
 * gateway address AND the pinned certificate match, so another network never receives it.
 */
private fun openHome(ctx: Context, store: WatchStore): Home? {
    val creds = CredStore(ctx, store.router).load() ?: return null
    val pin = store.certPin ?: return null
    if (store.rejects >= WatchStore.MAX_REJECTS) return null
    val lan = wifiLan(ctx) ?: return null
    if (lan.gateway != creds.ip) return null

    val api = RouterApi.forAddress(creds.ip, creds.user, creds.pass, lan.network.socketFactory)
    api.pinnedCert = pin
    if (runCatching { api.login() }.getOrDefault(false)) {
        store.rejects = 0
        return Home(api, lan, store)
    }
    if (api.loginRejected) {
        store.rejects += 1
        if (store.rejects == WatchStore.MAX_REJECTS) WatchNotifier.loginStopped(ctx, store.lang)
    }
    return null
}

/** Read-only check: new devices + usage. Never changes anything on the router. */
class CheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        if (!WatchStore(ctx).enabled || AppVisible.now) return@withContext Result.success()
        val home = openAnyHome(ctx) ?: return@withContext Result.success()
        val store = home.store
        try {
            runCatching {
                val live = home.api.liveDevices()
                // an unreadable block list must not turn a blocked device into a "new" one
                val blocked = home.api.macFilterList().map { it.mac }.toSet()
                store.process(live, live, blocked, home.lan.ownIps)
            }
            runCatching {
                home.api.wanBytes()?.let { (down, up) ->
                    StatsStore(ctx, store.router).tick(down, up, home.api.uptimeSeconds())
                }
            }
        } finally {
            runCatching { home.api.logoutNow() }
        }
        Result.success()
    }
}

/** Block / unblock asked for from the notification. */
class BlockWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        val store = WatchStore(ctx, inputData.getString("router") ?: return@withContext Result.failure())
        val mac = inputData.getString("mac") ?: return@withContext Result.failure()
        val name = inputData.getString("name") ?: mac
        val block = inputData.getBoolean("block", true)
        val home = openHome(ctx, store)
        val error = if (home == null)
            tr(store.lang, "Not connected to that router", "مش متصل بالراوتر ده")
        else try {
            val own = block && home.api.liveDevices()
                .any { it.mac == mac.uppercase() && WatchLogic.isOwn(it, home.lan.ownIps) }
            if (own) tr(store.lang, "This is your own phone", "ده موبايلك انت")
            else blockError(store.lang,
                if (block) home.api.blockMac(mac, name) else home.api.unblockMac(mac))
        } catch (e: Exception) {
            tr(store.lang, "The router did not answer", "الراوتر مردش")
        } finally {
            runCatching { home.api.logoutNow() }
        }
        if (error == null && !block) store.approve(mac, name)
        WatchNotifier.blockResult(ctx, store.lang, store.router, mac, name, block, error)
        Result.success()
    }
}

/** User-facing reason, or null when it worked. */
fun blockError(lang: String, r: WriteResult): String? = when (r) {
    is WriteResult.Success -> null
    is WriteResult.Denied -> tr(lang, "Not permitted (${r.code})", "الراوتر مش سامح (${r.code})")
    is WriteResult.ParamError -> tr(lang, "Router rejected it (${r.code})", "الراوتر رفضها (${r.code})")
    is WriteResult.Failed -> when (r.reason) {
        "whitelist" -> tr(lang, "MAC filter is in whitelist mode — change it in the router first",
            "فلتر الـMAC في وضع whitelist — غيّره من الراوتر أولاً")
        "mode" -> tr(lang, "Could not read the MAC filter mode, so nothing was changed",
            "معرفتش أقرا وضع فلتر الـMAC، فمغيّرتش حاجة")
        "wired" -> tr(lang, "This router can only block Wi-Fi devices", "الراوتر ده بيبلك أجهزة الواي فاي بس")
        else -> tr(lang, "Failed: ", "فشل: ") + r.reason
    }
}
