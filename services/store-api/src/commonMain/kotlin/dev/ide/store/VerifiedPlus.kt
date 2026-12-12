package dev.ide.store

/**
 * Server-authoritative verification and premium capability contracts.
 *
 * Verification proves identity/role; entitlements grant individual product capabilities.
 * A verified account is not automatically entitled to every premium feature, and a client
 * must never treat these DTOs as authorization for a write without a server-side check.
 */
enum class VerifiedPlusRole(val wire: String) {
    DEVELOPER("developer"),
    PUBLISHER("publisher"),
    STUDIO("studio"),
}

enum class VerificationRequestStatus(val wire: String) {
    PENDING("pending"),
    APPROVED("approved"),
    REJECTED("rejected"),
    SUSPENDED("suspended"),
}

enum class VerifiedPlusFeature(val key: String) {
    PREMIUM_PROFILE("premium_profile"),
    ADVANCED_ANALYTICS("advanced_analytics"),
    FEATURED_CONTENT("featured_content"),
    PROFILE_THEMES("profile_themes"),
    PUBLISHER_STUDIO("publisher_studio"),
    RELEASE_MANAGER("release_manager"),
    DOWNLOAD_INSIGHTS("download_insights"),
    PUBLISHER_ANNOUNCEMENTS("publisher_announcements"),
    TEAM_MANAGEMENT("team_management"),
    EXCLUSIVE_POSTS("exclusive_posts"),
    PRIORITY_MESSAGES("priority_messages"),
    CREATOR_SPOTLIGHT("creator_spotlight"),
    DEVELOPER_PORTFOLIO("developer_portfolio"),
    DEVELOPER_API("developer_api"),
    GITHUB_SYNC("github_sync"),
    EARLY_ACCESS("early_access"),
    PRIORITY_SUPPORT("priority_support"),
    VERIFIED_COLLECTIONS("verified_collections"),
    OWNERSHIP_PROTECTION("ownership_protection"),
}

/** An entitlement grant returned by a trusted backend. */
data class PublisherEntitlement(
    val id: String,
    val featureKey: String,
    val grantSource: String,
    val startsAt: String,
    val expiresAt: String? = null,
    val revokedAt: String? = null,
) {
    val active: Boolean
        get() = revokedAt == null
}

/** The signed-in user's verification state. */
data class VerifiedPlusAccount(
    val verified: Boolean,
    val role: VerifiedPlusRole? = null,
    val requestStatus: VerificationRequestStatus? = null,
    val entitlements: List<PublisherEntitlement> = emptyList(),
) {
    fun hasFeature(feature: VerifiedPlusFeature): Boolean =
        entitlements.any { it.featureKey == feature.key && it.active }
}

/** Public-facing publisher analytics; values are aggregates, never viewer identities. */
data class PublisherAnalytics(
    val profileViews: Long = 0,
    val projectViews: Long = 0,
    val downloads: Long = 0,
    val uniqueDownloads: Long? = null,
    val followerCount: Long = 0,
    val periodStart: String? = null,
    val periodEnd: String? = null,
)

/**
 * Contract for a future Verified+ transport.
 *
 * Default methods keep existing hosts and test doubles source-compatible until the
 * Supabase implementation and UI wiring are delivered. Mutations must be implemented
 * by trusted RPC/edge-function endpoints with RLS and entitlement checks.
 */
interface VerifiedPlusService {
    fun available(): Boolean = false

    fun myAccount(): StoreResult<VerifiedPlusAccount> =
        StoreResult.Unavailable("Verified+ is not available in this build")

    fun publisherAnalytics(handle: String): StoreResult<PublisherAnalytics> =
        StoreResult.Unavailable("Publisher analytics are not available in this build")

    fun requestVerification(
        role: VerifiedPlusRole,
        evidence: List<String>,
    ): StoreResult<String> =
        StoreResult.Unavailable("Verification requests are not available in this build")
}
