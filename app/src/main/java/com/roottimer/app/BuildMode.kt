package com.roottimer.app

/**
 * Build-time switches for the Pad 7 diagnostic APK.
 *
 * The diagnostic build only runs the read-only umhread path: it validates
 * the timer/pipe/KASLR/phys translation and stops before SELinux changes or
 * usermodehelper injection.  Auto-root is disabled so a panic cannot turn
 * into a boot loop.
 */
object BuildMode {
    const val DIAGNOSTIC = true
    const val EXPLOIT_MODE = "umhread"
}
