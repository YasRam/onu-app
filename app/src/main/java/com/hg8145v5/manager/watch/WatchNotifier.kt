package com.hg8145v5.manager.watch

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.RemoteInput
import androidx.core.content.ContextCompat
import com.hg8145v5.manager.MainActivity
import com.hg8145v5.manager.R
import com.hg8145v5.manager.ui.tr

object WatchNotifier {
    private const val CHANNEL = "new_devices"
    private const val LOGIN_ID = 1
    const val KEY_NAME = "name"

    fun canNotify(ctx: Context): Boolean =
        NotificationManagerCompat.from(ctx).areNotificationsEnabled() &&
            (Build.VERSION.SDK_INT < 33 || ContextCompat.checkSelfPermission(
                ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)

    /** "New device" with Name / Block / Ignore. Returns false when it could not be shown. */
    fun stranger(ctx: Context, lang: String, router: String, s: Stranger): Boolean {
        val d = s.device
        val twin = s.sameNameAs?.let {
            "\n" + tr(lang, "Same name as \"$it\": probably that device with a new address.",
                "نفس اسم «$it»: غالبًا هو نفس الجهاز بعنوان جديد.")
        }.orEmpty()
        val state = if (d.online) tr(lang, "online now", "متصل دلوقتي")
            else tr(lang, "was here, offline now", "كان متصل وخرج")
        val b = base(ctx, lang, tr(lang, "New device: ${d.name}", "جهاز جديد: ${d.name}"),
            "$state · ${d.mac}$twin")
            .addAction(nameAction(ctx, lang, router, d.mac, d.name))
            .addAction(action(ctx, WatchActionReceiver.BLOCK, router, d.mac, d.name, tr(lang, "Block", "بلوك"), true))
            .addAction(action(ctx, WatchActionReceiver.IGNORE, router, d.mac, d.name, tr(lang, "Ignore", "تجاهل"), false))
        return post(ctx, idOf(d.mac), b)
    }

    fun progress(ctx: Context, lang: String, mac: String, name: String, block: Boolean) {
        post(ctx, idOf(mac), base(ctx, lang, name,
            if (block) tr(lang, "Blocking…", "جاري البلوك…") else tr(lang, "Unblocking…", "جاري شيل البلوك…")))
    }

    /** Outcome of a block / unblock, offering the opposite action (or a retry when it failed). */
    fun blockResult(ctx: Context, lang: String, router: String, mac: String, name: String, block: Boolean, error: String?) {
        val text = when {
            error != null -> error
            block -> tr(lang, "Blocked", "اتعمله بلوك")
            else -> tr(lang, "Unblocked", "اتشال البلوك")
        }
        val offerBlock = if (error == null) !block else block
        val a = if (offerBlock)
            action(ctx, WatchActionReceiver.BLOCK, router, mac, name, tr(lang, "Block", "بلوك"), true)
        else action(ctx, WatchActionReceiver.UNBLOCK, router, mac, name, tr(lang, "Unblock", "شيل البلوك"), true)
        post(ctx, idOf(mac), base(ctx, lang, name, text).addAction(a))
    }

    fun loginStopped(ctx: Context, lang: String) {
        post(ctx, LOGIN_ID, base(ctx, lang,
            tr(lang, "Router check stopped", "فحص الراوتر وقف"),
            tr(lang, "The router refused the saved password. Open the app and sign in again.",
                "الراوتر رفض الباسورد المحفوظ. افتح التطبيق وسجّل دخول تاني.")))
    }

    fun cancel(ctx: Context, mac: String) = NotificationManagerCompat.from(ctx).cancel(idOf(mac))

    private fun idOf(mac: String) = mac.uppercase().hashCode()

    private fun base(ctx: Context, lang: String, title: String, text: String): NotificationCompat.Builder {
        if (Build.VERSION.SDK_INT >= 26) {
            ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, tr(lang, "New devices", "أجهزة جديدة"),
                    NotificationManager.IMPORTANCE_HIGH))
        }
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_router)
            .setContentTitle(title)
            .setContentText(text.substringBefore('\n'))
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(open)
            .setAutoCancel(true)
    }

    private fun intent(ctx: Context, what: String, router: String, mac: String, name: String) =
        Intent(ctx, WatchActionReceiver::class.java).setAction(what)
            .setData(Uri.parse("onu://device/$router/$mac"))      // keeps each device's PendingIntent distinct
            .putExtra("router", router).putExtra("mac", mac).putExtra("name", name)

    private fun action(ctx: Context, what: String, router: String, mac: String, name: String, label: String, unlock: Boolean) =
        NotificationCompat.Action.Builder(0, label, PendingIntent.getBroadcast(ctx, 0,
            intent(ctx, what, router, mac, name),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .setAuthenticationRequired(unlock).build()

    private fun nameAction(ctx: Context, lang: String, router: String, mac: String, name: String): NotificationCompat.Action {
        // inline reply: the system writes the typed text into this intent, so it must be mutable
        val mutable = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
        val pi = PendingIntent.getBroadcast(ctx, 0, intent(ctx, WatchActionReceiver.NAME, router, mac, name),
            mutable or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Action.Builder(0, tr(lang, "Name", "تسمية"), pi)
            .addRemoteInput(RemoteInput.Builder(KEY_NAME)
                .setLabel(tr(lang, "Whose device is it?", "جهاز مين؟")).build())
            .build()
    }

    private fun post(ctx: Context, id: Int, b: NotificationCompat.Builder): Boolean {
        if (!canNotify(ctx)) return false
        return try { NotificationManagerCompat.from(ctx).notify(id, b.build()); true }
        catch (e: SecurityException) { false }
    }
}
