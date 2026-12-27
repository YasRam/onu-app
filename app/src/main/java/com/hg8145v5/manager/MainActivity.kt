package com.hg8145v5.manager

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import com.hg8145v5.manager.ui.OnuApp
import com.hg8145v5.manager.ui.OnuTheme
import com.hg8145v5.manager.vm.RouterViewModel
import com.hg8145v5.manager.watch.AppVisible
import com.hg8145v5.manager.watch.WatchScheduler

class MainActivity : ComponentActivity() {
    private val vm: RouterViewModel by viewModels()

    override fun onStart() {
        super.onStart()
        AppVisible.now = true
        WatchScheduler.sync(this)
        vm.onResume()
    }

    override fun onStop() {
        AppVisible.now = false
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            LaunchedEffect(vm.switched) { if (vm.switched) { viewModelStore.clear(); recreate() } }
            val dark = when (vm.themeMode) {
                "light" -> false
                "dark" -> true
                else -> isSystemInDarkTheme()
            }
            OnuTheme(dark = dark, lang = vm.lang) {
                val dir = if (vm.lang == "ar") LayoutDirection.Rtl else LayoutDirection.Ltr
                CompositionLocalProvider(LocalLayoutDirection provides dir) {
                    OnuApp(vm)
                }
            }
        }
    }
}
