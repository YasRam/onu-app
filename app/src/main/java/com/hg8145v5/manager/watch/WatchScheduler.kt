package com.hg8145v5.manager.watch

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.util.concurrent.TimeUnit

/** When to look at the router: every 12 hours, and each time the phone joins Wi-Fi. */
object WatchScheduler {
    private const val PERIODIC = "watch_periodic"
    private const val SOON = "watch_soon"

    /** Match the schedule to the setting. Safe to call any number of times. */
    fun sync(ctx: Context) {
        val app = ctx.applicationContext
        val cm = app.getSystemService(ConnectivityManager::class.java)
        if (!WatchStore(app).enabled) {
            WorkManager.getInstance(app).cancelUniqueWork(PERIODIC)
            WorkManager.getInstance(app).cancelUniqueWork(SOON)
            runCatching { cm.unregisterNetworkCallback(wifiIntent(app)) }
            return
        }
        WorkManager.getInstance(app).enqueueUniquePeriodicWork(
            PERIODIC, ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<CheckWorker>(12, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.UNMETERED).build())
                .build())
        // registering again replaces the previous registration
        runCatching {
            cm.registerNetworkCallback(
                NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(),
                wifiIntent(app))
        }
    }

    fun checkSoon(ctx: Context) {
        WorkManager.getInstance(ctx).enqueueUniqueWork(SOON, ExistingWorkPolicy.KEEP,
            OneTimeWorkRequestBuilder<CheckWorker>().setInitialDelay(5, TimeUnit.SECONDS).build())
    }

    fun block(ctx: Context, router: String, mac: String, name: String, block: Boolean) {
        WorkManager.getInstance(ctx).enqueueUniqueWork("block_$mac", ExistingWorkPolicy.REPLACE,
            OneTimeWorkRequestBuilder<BlockWorker>()
                .setInputData(workDataOf("router" to router, "mac" to mac, "name" to name, "block" to block)).build())
    }

    private fun wifiIntent(ctx: Context): PendingIntent {
        // the system adds the network to this intent, so it must be mutable
        val mutable = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
        return PendingIntent.getBroadcast(ctx, 0, Intent(ctx, WifiReceiver::class.java),
            mutable or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
