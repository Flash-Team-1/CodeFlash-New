package dev.ide.store.impl

import dev.ide.platform.JsonReader
import dev.ide.store.PublisherAnalytics
import dev.ide.store.PublisherEntitlement
import dev.ide.store.StoreResult
import dev.ide.store.VerificationRequestStatus
import dev.ide.store.VerifiedPlusAccount
import dev.ide.store.VerifiedPlusRole
import dev.ide.store.VerifiedPlusService
import dev.ide.store.VerificationReviewRequest
import dev.ide.store.impl.platform.StoreHttp

/**
 * Authenticated Verified+ transport.
 *
 * Uses the signed-in user's access token and PostgREST RLS. No service-role key is accepted
 * or stored here. Every write remains subject to database-side policy.
 */
class SupabaseVerifiedPlusService(
    url: String,
    private val apiKey: String,
    private val session: SupabaseAccountService,
    connectTimeoutMs: Int = 10_000,
    readTimeoutMs: Int = 20_000,
) : VerifiedPlusService {

    private val base = url.trimEnd('/')
    private val http = StoreHttp(connectTimeoutMs, readTimeoutMs)

    override fun available(): Boolean = base.isNotBlank() && apiKey.isNotBlank()

    override fun myAccount(): StoreResult<VerifiedPlusAccount> {
        if (!available()) return StoreResult.Unavailable("Verified+ is not configured")
        val signedIn = session.current()
            ?: return StoreResult.Failed("Sign in to view your Verified+ account", 401)
        val token = session.bearer()
            ?: return StoreResult.Failed("Your session has expired. Sign in again.", 401)

        val requests = authenticatedGet(
            "/rest/v1/cf_verification_requests" +
                "?select=requested_role,status&user_id=eq.${signedIn.userId}" +
                "&order=created_at.desc&limit=1",
            token,
        )
        if (requests !is StoreResult.Ok) return requests.asAccountFailure()

        val entitlements = authenticatedGet(
            "/rest/v1/cf_publisher_entitlements" +
                "?select=id,feature_key,grant_source,starts_at,expires_at,revoked_at" +
                "&user_id=eq.${signedIn.userId}&order=created_at.desc",
            token,
        )
        if (entitlements !is StoreResult.Ok) return entitlements.asAccountFailure()

        val request = JsonReader.arr(JsonReader.parseOrNull(requests.value)).firstOrNull()
        val requestStatus = JsonReader.str(request, "status")?.toRequestStatus()
        val role = if (requestStatus == VerificationRequestStatus.APPROVED) {
            JsonReader.str(request, "requested_role")?.toRole()
        } else null

        val grants = JsonReader.arr(JsonReader.parseOrNull(entitlements.value)).mapNotNull { row ->
            val id = JsonReader.str(row, "id") ?: return@mapNotNull null
            val feature = JsonReader.str(row, "feature_key") ?: return@mapNotNull null
            PublisherEntitlement(
                id = id,
                featureKey = feature,
                grantSource = JsonReader.str(row, "grant_source") ?: "unknown",
                startsAt = JsonReader.str(row, "starts_at") ?: "",
                expiresAt = JsonReader.str(row, "expires_at"),
                revokedAt = JsonReader.str(row, "revoked_at"),
            )
        }

        return StoreResult.Ok(
            VerifiedPlusAccount(
                verified = requestStatus == VerificationRequestStatus.APPROVED,
                role = role,
                requestStatus = requestStatus,
                entitlements = grants,
            ),
        )
    }

    override fun requestVerification(
        role: VerifiedPlusRole,
        evidence: List<String>,
    ): StoreResult<String> {
        if (!available()) return StoreResult.Unavailable("Verified+ is not configured")
        if (evidence.size > MAX_EVIDENCE_ITEMS || evidence.any { it.isBlank() || it.length > MAX_EVIDENCE_LENGTH }) {
            return StoreResult.Failed("Evidence must contain up to 10 non-empty references, each at most 2,000 characters")
        }
        val signedIn = session.current()
            ?: return StoreResult.Failed("Sign in before requesting verification", 401)
        val token = session.bearer()
            ?: return StoreResult.Failed("Your session has expired. Sign in again.", 401)

        val body = buildString {
            append("{\"user_id\":")
            append(SupabaseStoreSource.jsonStr(signedIn.userId))
            append(",\"requested_role\":")
            append(SupabaseStoreSource.jsonStr(role.wire))
            append(",\"status\":\"pending\",\"evidence\":[")
            evidence.forEachIndexed { index, item ->
                if (index > 0) append(',')
                append(SupabaseStoreSource.jsonStr(item.trim()))
            }
            append("]}")
        }

        val reply = request(
            method = "POST",
            path = "/rest/v1/cf_verification_requests?select=id",
            body = body,
            token = token,
            headers = mapOf("Prefer" to "return=representation"),
        )
        return when (reply) {
            is StoreResult.Ok -> {
                val id = JsonReader.str(JsonReader.arr(JsonReader.parseOrNull(reply.value)).firstOrNull(), "id")
                if (id.isNullOrBlank()) StoreResult.Failed("Verification request was saved but no request id was returned")
                else StoreResult.Ok(id)
            }
            is StoreResult.Unavailable -> StoreResult.Unavailable(reply.reason)
            is StoreResult.Failed -> StoreResult.Failed(reply.message, reply.status)
        }
    }

    override fun adminRequests(): StoreResult<List<VerificationReviewRequest>> {
        if (!available()) return StoreResult.Unavailable("Verified+ is not configured")
        val token = session.bearer() ?: return StoreResult.Failed("Sign in to review verification requests", 401)
        return when (val result = request("GET", "/rest/v1/cf_verification_requests?select=id,user_id,requested_role,evidence,created_at&status=eq.pending&order=created_at.asc&limit=100", null, token)) {
            is StoreResult.Ok -> {
                val rows = JsonReader.arr(JsonReader.parseOrNull(result.value))
                StoreResult.Ok(rows.mapNotNull { row ->
                    val role = JsonReader.str(row, "requested_role")?.toRole() ?: return@mapNotNull null
                    val evidence = JsonReader.arr(JsonReader.obj(row)?.get("evidence")).mapNotNull { it as? String }
                    VerificationReviewRequest(
                        id = JsonReader.str(row, "id") ?: return@mapNotNull null,
                        userId = JsonReader.str(row, "user_id") ?: return@mapNotNull null,
                        requestedRole = role, evidence = evidence,
                        createdAt = JsonReader.str(row, "created_at") ?: "",
                    )
                })
            }
            is StoreResult.Unavailable -> StoreResult.Unavailable(result.reason)
            is StoreResult.Failed -> StoreResult.Failed(result.message, result.status)
        }
    }

    override fun adminReviewRequest(id: String, approved: Boolean, note: String?): StoreResult<Unit> {
        val token = session.bearer() ?: return StoreResult.Failed("Sign in to review verification requests", 401)
        val decision = if (approved) "approved" else "rejected"
        val body = "{\"p_request_id\":" + SupabaseStoreSource.jsonStr(id) + ",\"p_decision\":" + SupabaseStoreSource.jsonStr(decision) + ",\"p_note\":" + (note?.let { SupabaseStoreSource.jsonStr(it) } ?: "null") + "}"
        return unit(rpc("cf_admin_review_verification", body, token))
    }

    override fun adminGrantEntitlement(userId: String, featureKey: String, expiresAt: String?): StoreResult<String> {
        val token = session.bearer() ?: return StoreResult.Failed("Sign in to manage entitlements", 401)
        if (featureKey !in ALLOWED_FEATURES) return StoreResult.Failed("Unknown Verified+ feature")
        val body = "{\"p_user_id\":" + SupabaseStoreSource.jsonStr(userId) + ",\"p_feature_key\":" + SupabaseStoreSource.jsonStr(featureKey) + ",\"p_expires_at\":" + (expiresAt?.let { SupabaseStoreSource.jsonStr(it) } ?: "null") + "}"
        return when (val result = rpc("cf_admin_grant_entitlement", body, token)) {
            is StoreResult.Ok -> {
                val parsed = JsonReader.parseOrNull(result.value)
                val id = (parsed as? String) ?: JsonReader.str(parsed, "id") ?: result.value.trim('"')
                StoreResult.Ok(id)
            }
            is StoreResult.Unavailable -> StoreResult.Unavailable(result.reason)
            is StoreResult.Failed -> StoreResult.Failed(result.message, result.status)
        }
    }

    override fun adminRevokeEntitlement(id: String, note: String?): StoreResult<Unit> {
        val token = session.bearer() ?: return StoreResult.Failed("Sign in to manage entitlements", 401)
        val body = "{\"p_entitlement_id\":" + SupabaseStoreSource.jsonStr(id) + ",\"p_note\":" + (note?.let { SupabaseStoreSource.jsonStr(it) } ?: "null") + "}"
        return unit(rpc("cf_admin_revoke_entitlement", body, token))
    }

    private fun rpc(name: String, body: String, token: String): StoreResult<String> = request("POST", "/rest/v1/rpc/" + name, body, token)
    private fun unit(result: StoreResult<String>): StoreResult<Unit> = when (result) {
        is StoreResult.Ok -> StoreResult.Ok(Unit)
        is StoreResult.Unavailable -> StoreResult.Unavailable(result.reason)
        is StoreResult.Failed -> StoreResult.Failed(result.message, result.status)
    }
    /**
     * Analytics intentionally stays unavailable until a trustworthy event/aggregate source is
     * installed. Returning fabricated zeroes would mislead publishers.
     */
    override fun publisherAnalytics(handle: String): StoreResult<PublisherAnalytics> =
        StoreResult.Unavailable("Publisher analytics will be enabled after the analytics event pipeline is deployed")

    private fun authenticatedGet(path: String, token: String): StoreResult<String> =
        request("GET", path, null, token)

    private fun request(
        method: String,
        path: String,
        body: String?,
        token: String,
        headers: Map<String, String> = emptyMap(),
    ): StoreResult<String> {
        val requestHeaders = buildMap {
            put("apikey", apiKey)
            put("Authorization", "Bearer $token")
            if (body != null) put("Content-Type", "application/json")
            putAll(headers)
        }
        var response = http.request(method, "$base$path", requestHeaders, body)
        if (response.status == 401) {
            val refreshed = session.reauthorize(token)
            if (refreshed != null && refreshed != token) {
                val retryHeaders = requestHeaders.toMutableMap().apply {
                    put("Authorization", "Bearer $refreshed")
                }
                response = http.request(method, "$base$path", retryHeaders, body)
            }
        }
        return when {
            response.error != null -> StoreResult.Unavailable(response.error)
            response.status in 200..299 -> StoreResult.Ok(response.body)
            response.status == 429 || response.status >= 500 ->
                StoreResult.Unavailable("Verified+ service unavailable (HTTP ${response.status})")
            else -> {
                val parsed = JsonReader.parseOrNull(response.body)
                val message = JsonReader.str(parsed, "message")
                    ?: JsonReader.str(parsed, "error_description")
                    ?: "Verified+ request rejected (HTTP ${response.status})"
                StoreResult.Failed(message, response.status)
            }
        }
    }

    private fun String.toRole(): VerifiedPlusRole? = when (this) {
        "developer" -> VerifiedPlusRole.DEVELOPER
        "publisher" -> VerifiedPlusRole.PUBLISHER
        "studio" -> VerifiedPlusRole.STUDIO
        else -> null
    }

    private fun String.toRequestStatus(): VerificationRequestStatus? = when (this) {
        "pending" -> VerificationRequestStatus.PENDING
        "approved" -> VerificationRequestStatus.APPROVED
        "rejected" -> VerificationRequestStatus.REJECTED
        "suspended" -> VerificationRequestStatus.SUSPENDED
        else -> null
    }

    private fun StoreResult<String>.asAccountFailure(): StoreResult<VerifiedPlusAccount> = when (this) {
        is StoreResult.Ok -> StoreResult.Failed("Unexpected Verified+ response")
        is StoreResult.Unavailable -> StoreResult.Unavailable(reason)
        is StoreResult.Failed -> StoreResult.Failed(message, status)
    }

    companion object {
        private const val MAX_EVIDENCE_ITEMS = 10
        private const val MAX_EVIDENCE_LENGTH = 2_000
        private val ALLOWED_FEATURES = setOf(
            "premium_profile", "advanced_analytics", "featured_content", "profile_themes",
            "publisher_studio", "release_manager", "download_insights", "publisher_announcements",
            "team_management", "exclusive_posts", "priority_messages", "creator_spotlight",
            "developer_portfolio", "developer_api", "github_sync", "early_access",
            "priority_support", "verified_collections", "ownership_protection",
        )
    }
}
