package com.hg8145v5.manager.watch

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.RemoteInput

/** Buttons of the "new device" notification. */
class WatchActionReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val mac = i.getStringExtra("mac") ?: return
        val name = i.getStringExtra("name") ?: mac
        val store = WatchStore(ctx)
        when (i.action) {
            NAME -> {
                val typed = RemoteInput.getResultsFromIntent(i)
                    ?.getCharSequence(WatchNotifier.KEY_NAME)?.toString().orEmpty()
                val label = WatchLogic.cleanName(typed)
                if (label.isNotEmpty()) store.setLabel(mac, name, label) else store.approve(mac, name)
                WatchNotifier.cancel(ctx, mac)
            }
            IGNORE -> { store.approve(mac, name); WatchNotifier.cancel(ctx, mac) }
            BLOCK, UNBLOCK -> {
                val block = i.action == BLOCK
                WatchNotifier.progress(ctx, store.lang, mac, name, block)
                WatchScheduler.block(ctx, mac, name, block)
            }
        }
    }

    companion object {
        const val NAME = "watch.NAME"
        const val BLOCK = "watch.BLOCK"
        const val UNBLOCK = "watch.UNBLOCK"
        const val IGNORE = "watch.IGNORE"
    }
}

/** The phone joined a Wi-Fi network. */
class WifiReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val store = WatchStore(ctx)
        if (store.enabled && System.currentTimeMillis() - store.lastCheck !in 0L..MIN_GAP_MS)
            WatchScheduler.checkSoon(ctx)
    }

    private companion object { const val MIN_GAP_MS = 15 * 60_000L }
}

/** The Wi-Fi trigger does not survive a phone restart or an app update: set it again. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED || i.action == Intent.ACTION_MY_PACKAGE_REPLACED)
            WatchScheduler.sync(ctx)
    }
}
