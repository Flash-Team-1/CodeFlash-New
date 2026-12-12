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
    val revoked: Boolean
        get() = revokedAt != null
}

/** The signed-in publisher's premium profile configuration. */
data class PublisherPremiumProfile(
    val bannerUrl: String? = null,
    val themeKey: String = "default",
    val portfolioSlug: String? = null,
    val portfolioVisible: Boolean = false,
    val bio: String? = null,
    val skills: List<String> = emptyList(),
    val externalLinks: List<String> = emptyList(),
)

/** The signed-in user's verification state. */
data class VerifiedPlusAccount(
    val verified: Boolean,
    val role: VerifiedPlusRole? = null,
    val requestStatus: VerificationRequestStatus? = null,
    val entitlements: List<PublisherEntitlement> = emptyList(),
) {
}

/** A pending identity request shown only to authorized moderators. */
data class VerificationReviewRequest(
    val id: String,
    val userId: String,
    val requestedRole: VerifiedPlusRole,
    val evidence: List<String>,
    val createdAt: String,
)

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
 * Verified+ transport port. The Supabase implementation uses the signed-in user's JWT and
 * PostgREST RLS. Default methods keep hosts and test doubles source-compatible while UI wiring
 * and the remaining server capabilities are delivered. Mutations must remain server-authorized.
 */
interface VerifiedPlusService {
    fun available(): Boolean = false

    fun myAccount(): StoreResult<VerifiedPlusAccount> =
        StoreResult.Unavailable("Verified+ is not available in this build")

    fun publisherAnalytics(handle: String): StoreResult<PublisherAnalytics> =
        StoreResult.Unavailable("Publisher analytics are not available in this build")

    fun myPremiumProfile(): StoreResult<PublisherPremiumProfile> =
        StoreResult.Unavailable("Premium profile is not available in this build")

    fun savePremiumProfile(profile: PublisherPremiumProfile): StoreResult<Unit> =
        StoreResult.Unavailable("Premium profile editing is not available in this build")

    fun requestVerification(
        role: VerifiedPlusRole,
        evidence: List<String>,
    ): StoreResult<String> =
        StoreResult.Unavailable("Verification requests are not available in this build")

    fun adminRequests(): StoreResult<List<VerificationReviewRequest>> =
        StoreResult.Unavailable("Verification review is not available in this build")

    fun adminReviewRequest(id: String, approved: Boolean, note: String? = null): StoreResult<Unit> =
        StoreResult.Unavailable("Verification review is not available in this build")

    fun adminGrantEntitlement(userId: String, featureKey: String, expiresAt: String? = null): StoreResult<String> =
        StoreResult.Unavailable("Entitlement management is not available in this build")

    fun adminRevokeEntitlement(id: String, note: String? = null): StoreResult<Unit> =
        StoreResult.Unavailable("Entitlement management is not available in this build")

    companion object {
        val Unsupported: VerifiedPlusService = object : VerifiedPlusService {}
    }
}
