// 元启深空 (yuanqi-shenkong) — Android client: configuration profiles.
//
// Original code written for this project. Pure Kotlin with no
// Android dependency, so it compiles and tests on a plain JVM
// like the rest of core/. SessionState adapts it to the app's
// private SharedPreferences; tokens live only there (app-private
// storage), never in logs and never in the repository.
//
// One profile is a full connection setup: connection code (or
// server + both tokens manually),
// client name, forwards, domain routes, and the opt-in serving
// switches. TLS fingerprint pins and expected fingerprints are
// stored per server endpoint elsewhere (SessionState), so they
// follow whichever profile points at that endpoint.

package dev.yuanqi.core

/** Name of the profile an old single-config install migrates to. */
const val DEFAULT_PROFILE_NAME = "默认"

/** Hard cap on profiles, so storage and the picker stay sane. */
const val MAX_PROFILES = 32

/** One named configuration profile. Never log its tokens. */
data class Profile(
    val name: String,
    /** Connection code (yq1.…): one-string setup; when set it is
     *  the source of truth for server/fingerprint/token(s).
     *  Contains the token: never log it. */
    val connectionCode: String = "",
    val server: String = "",
    val clientToken: String = "",
    val operatorToken: String = "",
    val clientName: String = "android",
    val forwardsText: String = "",
    val udpForwardsText: String = "",
    val domainsText: String = "",
    val enableShell: Boolean = false,
    val enableFiles: Boolean = false,
    /** P2P direct links: this phone as client / as operator. */
    val p2pClient: Boolean = false,
    val p2pOperator: Boolean = false
) {
    /** Redacted: tokens must never be printable. */
    override fun toString(): String =
        "Profile(name=$name, connectionCode=<redacted>, server=$server, " +
            "clientToken=<redacted>, " +
            "operatorToken=<redacted>, clientName=$clientName)"
}

/**
 * The profile list plus which one is active. Invariants: at
 * least one profile, names unique and valid, [activeIndex] in
 * range. Every mutator preserves them or throws
 * [IllegalArgumentException] with a user-facing message and
 * leaves the store unchanged.
 */
class ProfileStore private constructor(
    private val profiles: MutableList<Profile>,
    activeIndex: Int
) {
    var activeIndex: Int = activeIndex
        private set

    val size: Int get() = profiles.size

    fun names(): List<String> = profiles.map { it.name }

    fun active(): Profile = profiles[activeIndex]

    fun activeName(): String = active().name

    /** Replace the active profile's settings (name kept). */
    fun updateActive(profile: Profile) {
        profiles[activeIndex] = profile.copy(name = activeName())
    }

    /** Add a profile (not switched to); returns its index. */
    fun add(profile: Profile): Int {
        if (profiles.size >= MAX_PROFILES) {
            throw IllegalArgumentException("档案最多 $MAX_PROFILES 个")
        }
        val name = checkNewName(profile.name, except = null)
        profiles.add(profile.copy(name = name))
        return profiles.size - 1
    }

    fun rename(index: Int, name: String) {
        requireIndex(index)
        profiles[index] = profiles[index].copy(name = checkNewName(name, except = index))
    }

    /**
     * Delete a profile. The last one cannot be deleted; deleting
     * the active one activates its neighbour.
     */
    fun delete(index: Int) {
        requireIndex(index)
        if (profiles.size == 1) {
            throw IllegalArgumentException("至少保留一个档案")
        }
        profiles.removeAt(index)
        if (activeIndex > index) {
            activeIndex--
        } else if (activeIndex == index && activeIndex >= profiles.size) {
            activeIndex = profiles.size - 1
        }
    }

    fun switch(index: Int) {
        requireIndex(index)
        activeIndex = index
    }

    fun switchTo(name: String) {
        val index = profiles.indexOfFirst { it.name == name }
        if (index < 0) throw IllegalArgumentException("档案不存在：$name")
        activeIndex = index
    }

    /** Snapshot for persistence (defensive copy). */
    fun snapshot(): List<Profile> = profiles.toList()

    private fun requireIndex(index: Int) {
        if (index !in profiles.indices) {
            throw IllegalArgumentException("档案不存在")
        }
    }

    private fun checkNewName(raw: String, except: Int?): String {
        val name = raw.trim()
        validateProfileName(name)
        if (profiles.withIndex().any { (i, p) -> i != except && p.name == name }) {
            throw IllegalArgumentException("档案名已存在：$name")
        }
        return name
    }

    companion object {
        /** One profile (the migration / first-run shape). */
        fun single(profile: Profile): ProfileStore =
            ProfileStore(mutableListOf(profile), 0)

        /**
         * Build from a loaded list, repairing the active index
         * and dropping duplicate/invalid names. Null when
         * nothing usable remains (caller migrates the old
         * single config instead).
         */
        fun fromLoaded(profiles: List<Profile>, activeName: String?): ProfileStore? {
            val kept = ArrayList<Profile>()
            for (profile in profiles) {
                val name = profile.name.trim()
                val valid = try {
                    validateProfileName(name)
                    true
                } catch (e: IllegalArgumentException) {
                    false
                }
                if (!valid || kept.any { it.name == name } || kept.size >= MAX_PROFILES) {
                    continue
                }
                kept.add(profile.copy(name = name))
            }
            if (kept.isEmpty()) return null
            val active = kept.indexOfFirst { it.name == activeName?.trim() }
                .takeIf { it >= 0 } ?: 0
            return ProfileStore(kept, active)
        }
    }
}

/** Profile names: 1-64 chars, no control characters. */
fun validateProfileName(name: String) {
    val trimmed = name.trim()
    if (trimmed.isEmpty()) throw IllegalArgumentException("档案名不能为空")
    if (trimmed.length > 64) throw IllegalArgumentException("档案名最长 64 字")
    if (trimmed.any { it.isISOControl() }) {
        throw IllegalArgumentException("档案名不能含控制字符")
    }
}
