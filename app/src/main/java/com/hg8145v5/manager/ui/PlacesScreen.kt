package com.hg8145v5.manager.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.hg8145v5.manager.data.Gear
import com.hg8145v5.manager.data.GearStore
import com.hg8145v5.manager.vm.RouterViewModel

/** Open a device's own management page in the browser, which handles its certificate and sign-in. */
internal fun openPage(ctx: Context, url: String) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        .onFailure { Toast.makeText(ctx, url, Toast.LENGTH_LONG).show() }
}

private val KINDS = listOf("switch" to ("Switch" to "سويتش"), "ap" to ("Access point" to "أكسس بوينت"),
    "omada" to ("Omada" to "Omada"), "router" to ("Other router" to "راوتر تاني"))

/** Saved routers, plus switches / access points / anything else with a web page. */
@Composable
internal fun PlacesScreen(vm: RouterViewModel) {
    val tk = tk()
    val ctx = LocalContext.current
    fun s(en: String, ar: String) = tr(vm.lang, en, ar)
    var adding by remember { mutableStateOf("") }          // "", "router" or "gear"
    var editing by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { vm.checkGear() }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().imePadding()
            .verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(s("Routers & equipment", "الراوترات والأجهزة"), Modifier.weight(1f), fontFamily = tk.ui,
                fontWeight = FontWeight.W700, fontSize = 19.sp, color = tk.ink)
            IconBtn(WIcon.close, s("Close", "إغلاق")) { vm.showPlaces = false }
        }

        SectionHeader(s("Routers (Huawei HG8145V5, ZTE H168N)", "الراوترات (Huawei HG8145V5 وZTE H168N)"), null)
        Text(s("The app opens the router you are connected to by itself. Tap one to open it yourself.",
            "الأبليكيشن بيفتح لوحده الراوتر اللي انت متصل بيه. اضغط على أي واحد تفتحه بنفسك."),
            fontFamily = tk.ui, fontSize = 12.sp, color = tk.ink2)
        PanelCard {
            vm.routers.forEachIndexed { i, r ->
                if (i > 0) Divider2()
                val on = r.id == vm.currentRouter
                Line(vm.routerTitle(r), r.ip.ifEmpty { s("not signed in yet", "لسه مدخلتش عليه") },
                    if (on) s("Selected", "المختار") else null, true,
                    onEdit = { editing = if (editing == r.id) null else r.id }) { vm.switchTo(r.id) }
                if (editing == r.id) {
                    var name by remember { mutableStateOf(r.name) }
                    Column(Modifier.padding(14.dp)) {
                        Field(vm, s("Name", "الاسم"), name, { name = it })
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            GhostButton(s("Save", "حفظ"), Modifier.weight(1f)) { vm.renameRouter(r.id, name); editing = null }
                            if (vm.routers.size > 1) GhostButton(s("Delete", "حذف"), Modifier.weight(1f)) {
                                editing = null; vm.removeRouter(r.id)
                            }
                        }
                    }
                }
            }
        }
        if (adding == "router") PanelCard {
            var name by remember { mutableStateOf("") }
            var ip by remember { mutableStateOf(vm.unknownGateway ?: "192.168.100.1") }
            Column(Modifier.padding(14.dp)) {
                Field(vm, s("Name", "الاسم"), name, { name = it }, placeholder = s("e.g. Office", "مثلًا: الشغل"))
                Field(vm, s("Router address", "عنوان الراوتر"), ip, { ip = it }, mono = true)
                PrimaryButton(s("Add", "إضافة"), null, false, ip.isNotBlank()) { vm.addRouter(name, ip.trim()) }
            }
        } else GhostButton(s("+ Add router", "+ إضافة راوتر"), Modifier.fillMaxWidth()) { adding = "router" }

        SectionHeader(s("Switches, access points, others", "السويتشات والأكسس بوينت وغيرهم"), null)
        Text(s("Opens the device's own page in the browser. The app does not keep its password.",
            "بيفتح صفحة الجهاز نفسه في المتصفح. الأبليكيشن مش بيحفظ الباسورد بتاعه."),
            fontFamily = tk.ui, fontSize = 12.sp, color = tk.ink2)
        if (vm.gear.isNotEmpty()) PanelCard {
            vm.gear.forEachIndexed { i, g ->
                if (i > 0) Divider2()
                val kind = KINDS.firstOrNull { it.first == g.kind }?.second?.let { s(it.first, it.second) }.orEmpty()
                val up = vm.gearUp[g.url]
                Line(g.name.ifEmpty { kind }, "$kind · ${g.url.substringAfter("://")}",
                    when (up) { null -> "…"; true -> s("Reachable", "شغال"); false -> s("No answer", "مبيردش") }, up != false,
                    onEdit = { editing = if (editing == "g$i") null else "g$i" }) { openPage(ctx, g.url) }
                if (editing == "g$i") Box(Modifier.padding(14.dp)) {
                    GhostButton(s("Delete", "حذف"), Modifier.fillMaxWidth()) { editing = null; vm.saveGear(vm.gear - g) }
                }
            }
        }
        if (adding == "gear") PanelCard {
            var kind by remember { mutableStateOf("switch") }
            var name by remember { mutableStateOf("") }
            var url by remember { mutableStateOf("") }
            val clean = GearStore.cleanUrl(url)
            Column(Modifier.padding(14.dp)) {
                KINDS.chunked(2).forEach { row ->
                    Row(Modifier.padding(bottom = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        row.forEach { (k, label) ->
                            val on = kind == k
                            Box(Modifier.weight(1f).clip(RoundedCornerShape(10.dp))
                                .background(if (on) tk.accentSoft else tk.surface3).clickable { kind = k }
                                .padding(vertical = 10.dp), Alignment.Center) {
                                Text(s(label.first, label.second), fontFamily = tk.ui, fontSize = 13.sp,
                                    fontWeight = FontWeight.W600, color = if (on) tk.accent else tk.ink2)
                            }
                        }
                    }
                }
                Field(vm, s("Name", "الاسم"), name, { name = it }, placeholder = s("e.g. 2nd floor", "مثلًا: الدور التاني"))
                Field(vm, s("Address", "العنوان"), url, { url = it }, mono = true, placeholder = "192.168.1.10")
                PrimaryButton(s("Add", "إضافة"), null, false, clean != null) {
                    clean?.let { vm.saveGear(vm.gear + Gear(kind, name, it)) }; adding = ""
                }
            }
        } else GhostButton(s("+ Add device", "+ إضافة جهاز"), Modifier.fillMaxWidth()) { adding = "gear" }
        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun Line(title: String, sub: String, badge: String?, good: Boolean, onEdit: () -> Unit, onClick: () -> Unit) {
    val tk = tk()
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, fontFamily = tk.ui, fontWeight = FontWeight.W600, fontSize = 14.sp, color = tk.ink)
            Text(sub, fontFamily = tk.ui, fontSize = 12.sp, color = tk.ink2)
        }
        if (badge != null) Badge(badge, if (good) tk.good else tk.bad, if (good) tk.goodSoft else tk.badSoft)
        Text("⋮", Modifier.clickable(onClick = onEdit).padding(horizontal = 14.dp, vertical = 6.dp),
            fontSize = 20.sp, color = tk.ink3)
    }
}

/** Reads each kind of data once and says in plain words what works on this router. */
@Composable
internal fun SelfTestCard(vm: RouterViewModel) {
    val tk = tk()
    val ctx = LocalContext.current
    fun s(en: String, ar: String) = tr(vm.lang, en, ar)
    PanelCard {
        RowAction(WIcon.search, s("What works on this router?", "إيه اللي شغال على الراوتر ده؟"),
            if (vm.checking) s("Checking…", "جاري الفحص…") else s("Reads only, changes nothing", "قراية بس، مش بيغيّر حاجة"),
            tk.accent, tk.accentSoft) { vm.selfTest() }
        if (vm.isZte) {
            Divider2()
            RowAction(WIcon.search, s("Send the page check", "ابعت فحص الصفحات"),
                if (vm.reporting) s("Reading the pages, about a minute…", "بيقرا الصفحات، حوالي دقيقة…")
                else s("Field names only, no passwords", "أسماء الخانات بس، من غير باسوردات"),
                tk.accent, tk.accentSoft) {
                vm.routerReport { text ->
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
                    runCatching { ctx.startActivity(Intent.createChooser(send, null)) }
                }
            }
        }
        vm.checks.forEach { c ->
            Divider2()
            Row(Modifier.padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(c.name, fontFamily = tk.ui, fontWeight = FontWeight.W600, fontSize = 13.sp, color = tk.ink)
                    Text(c.note, fontFamily = tk.ui, fontSize = 11.5.sp, color = tk.ink2)
                }
                Badge(if (c.ok) s("Readable", "بيتقري") else s("Failed", "مش شغال"),
                    if (c.ok) tk.good else tk.bad, if (c.ok) tk.goodSoft else tk.badSoft)
            }
        }
    }
}
