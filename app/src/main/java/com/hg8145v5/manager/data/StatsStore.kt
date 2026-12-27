package com.hg8145v5.manager.data

import android.content.Context
import java.util.Calendar

/** Turns two readings of a router byte counter into "bytes used in between". */
object UsageMath {
    private const val WRAP = 1L shl 32

    /**
     * The counter restarts from 0 with the router, so after a restart only what it shows now can be
     * counted. A drop without a restart, from just under 4 GB, is a 32-bit counter rolling over.
     */
    fun delta(last: Long, now: Long, elapsedMs: Long, uptimeSec: Long): Long {
        val rebooted = uptimeSec >= 0 && uptimeSec * 1000 + 60_000 < elapsedMs
        return when {
            rebooted -> now
            now >= last -> now - last
            last in (WRAP / 4 * 3) until WRAP -> WRAP - last + now
            else -> now
        }
    }
}

data class Usage(val today: Long, val month: Long)

/** Router-wide usage (download + upload) per local calendar day. */
class StatsStore(context: Context, router: String = RouterBook(context).current) {
    private val p = context.applicationContext
        .getSharedPreferences(RouterBook.file("hg8145v5_usage", router), Context.MODE_PRIVATE)

    fun tick(downNow: Long, upNow: Long, uptimeSec: Long): Usage = synchronized(LOCK) {
        val now = System.currentTimeMillis()
        val lastDown = p.getLong("last_down", -1L)
        val lastUp = p.getLong("last_up", -1L)
        val e = p.edit()
        if (lastDown >= 0 && lastUp >= 0) {
            val gap = now - p.getLong("last_ts", now)
            val used = UsageMath.delta(lastDown, downNow, gap, uptimeSec) +
                UsageMath.delta(lastUp, upNow, gap, uptimeSec)
            val k = "day_${today()}"
            e.putLong(k, p.getLong(k, 0L) + used)
        }
        e.putLong("last_down", downNow).putLong("last_up", upNow).putLong("last_ts", now).apply()
        read()
    }

    fun read(): Usage {
        val day = today()
        val month = p.all.entries.sumOf { (k, v) ->
            val d = k.removePrefix("day_").toIntOrNull()
            if (k.startsWith("day_") && d != null && d / 100 == day / 100) v as? Long ?: 0L else 0L
        }
        return Usage(p.getLong("day_$day", 0L), month)
    }

    /** yyyyMMdd in the phone's time zone. */
    private fun today(): Int = Calendar.getInstance().let {
        it.get(Calendar.YEAR) * 10000 + (it.get(Calendar.MONTH) + 1) * 100 + it.get(Calendar.DAY_OF_MONTH)
    }

    private companion object { val LOCK = Any() }
}
