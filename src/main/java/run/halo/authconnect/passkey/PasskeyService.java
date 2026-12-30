package run.halo.authconnect.passkey;

import com.webauthn4j.WebAuthnAuthenticationManager;
import com.webauthn4j.WebAuthnRegistrationManager;
import com.webauthn4j.converter.AttestationObjectConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.util.Base64UrlUtil;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import run.halo.app.infra.ExternalUrlSupplier;
import run.halo.authconnect.config.AuthConnectSettings;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** WebAuthn registration and authentication logic for passkeys. */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasskeyService {

    private static final JsonMapper JSON = JsonMapper.shared();

    private static final ObjectConverter OBJECT_CONVERTER = new ObjectConverter();

    private static final WebAuthnRegistrationManager REGISTRATION_MANAGER =
            WebAuthnRegistrationManager.createNonStrictWebAuthnRegistrationManager(OBJECT_CONVERTER);

    private static final WebAuthnAuthenticationManager AUTHENTICATION_MANAGER =
            new WebAuthnAuthenticationManager(List.of(), OBJECT_CONVERTER);

    private static final AttestationObjectConverter ATTESTATION_OBJECT_CONVERTER =
            new AttestationObjectConverter(OBJECT_CONVERTER);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final int CHALLENGE_BYTES = 32;

    private static final int MAX_CREDENTIAL_ID_BYTES = 1024;

    private static final int MAX_NAME_LENGTH = 64;

    private static final List<PublicKeyCredentialParameters> PUB_KEY_CRED_PARAMS = List.of(
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.EdDSA));

    private static final List<Map<String, Object>> PUB_KEY_CRED_PARAM_JSON =
            List.of(credentialParam(-7), credentialParam(-257), credentialParam(-8));

    private final AuthConnectSettings settings;

    private final ExternalUrlSupplier externalUrlSupplier;

    private final PasskeyCredentialRepository repository;

    private final PasskeyChallengeStore challengeStore;

    public Mono<RuntimeConfig> runtimeConfig(ServerWebExchange exchange) {
        return settings.passkeySetting().flatMap(setting -> {
            if (!setting.isEnabled()) {
                return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "通行密钥登录未启用"));
            }
            try {
                var siteUri = resolveSiteUri(exchange);
                var scheme = siteUri.getScheme() == null
                        ? "https"
                        : siteUri.getScheme().toLowerCase(Locale.ROOT);
                var host = siteUri.getHost();
                if (!StringUtils.hasText(host)) {
                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "无法确定站点域名"));
                }
                var lowerHost = host.toLowerCase(Locale.ROOT);
                if (!"https".equals(scheme) && !isLocalhost(lowerHost)) {
                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥需要 HTTPS 访问"));
                }
                if (isIpAddress(lowerHost) && !isLocalhost(lowerHost)) {
                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥需要域名访问，不能使用 IP 地址"));
                }
                var origin = buildOrigin(scheme, siteUri);
                var rpId = trimToEmpty(setting.getRpId()).toLowerCase(Locale.ROOT);
                if (!StringUtils.hasText(rpId)) {
                    rpId = lowerHost;
                } else if (rpId.contains("://")
                        || rpId.contains("/")
                        || rpId.contains(":")
                        || rpId.chars().anyMatch(Character::isWhitespace)
                        || (!lowerHost.equals(rpId) && !lowerHost.endsWith("." + rpId))) {
                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "Passkey RP ID 与站点域名不匹配"));
                }
                var rpName = trimToEmpty(setting.getRpName());
                if (!StringUtils.hasText(rpName)) {
                    rpName = "Halo";
                }
                return Mono.just(new RuntimeConfig(origin, rpId, rpName));
            } catch (IllegalArgumentException error) {
                return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "站点访问地址配置无效"));
            }
        });
    }

    public Mono<Map<String, Object>> registrationOptions(ServerWebExchange exchange, String username, String rawName) {
        return runtimeConfig(exchange)
                .flatMap(config -> repository
                        .listByUsername(username)
                        .collectList()
                        .flatMap(existing -> {
                            if (existing.size() >= PasskeyCredentialRepository.MAX_PASSKEYS_PER_USER) {
                                return Mono.error(new PasskeyException(
                                        HttpStatus.BAD_REQUEST,
                                        "每个账号最多绑定 " + PasskeyCredentialRepository.MAX_PASSKEYS_PER_USER + " 个通行密钥"));
                            }
                            var challenge = newChallenge();
                            var name = normalizeName(rawName, "我的通行密钥");
                            return challengeStore
                                    .issue(
                                            exchange,
                                            "register",
                                            username,
                                            challenge,
                                            config.origin(),
                                            config.rpId(),
                                            name)
                                    .map(pending -> buildRegistrationOptions(config, username, challenge, existing));
                        }));
    }

    public Mono<PasskeyCredential> verifyRegistration(
            ServerWebExchange exchange, String username, String credentialJson) {
        return runtimeConfig(exchange)
                .then(challengeStore.consume(exchange, "register"))
                .flatMap(pending -> {
                    if (!username.equals(pending.username())) {
                        return Mono.error(new PasskeyException(HttpStatus.FORBIDDEN, "当前登录账号已变化，请重试"));
                    }
                    return Mono.fromCallable(() -> verifyRegistrationCrypto(pending, credentialJson))
                            .subscribeOn(Schedulers.boundedElastic())
                            .onErrorMap(error -> !(error instanceof PasskeyException), error -> {
                                log.debug(
                                        "Passkey registration verification failed: {}",
                                        error.getClass().getSimpleName());
                                return new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥验证失败，请重试");
                            })
                            .flatMap(verified -> repository
                                    .findByCredentialId(verified.credentialId())
                                    .flatMap(existing -> Mono.<PasskeyCredential>error(
                                            new PasskeyException(HttpStatus.CONFLICT, "该通行密钥已经绑定")))
                                    .switchIfEmpty(Mono.defer(() -> repository.create(
                                            username,
                                            verified.credentialId(),
                                            verified.attestationObject(),
                                            verified.signCount(),
                                            pending.credentialName(),
                                            verified.transports(),
                                            verified.aaguid()))));
                });
    }

    public Mono<Map<String, Object>> loginOptions(ServerWebExchange exchange, String rawUsername) {
        var username = trimToEmpty(rawUsername);
        return runtimeConfig(exchange).flatMap(config -> {
            var credentials = StringUtils.hasText(username)
                    ? repository.listByUsername(username).collectList()
                    : Mono.just(List.<PasskeyCredential>of());
            return credentials.flatMap(list -> {
                var challenge = newChallenge();
                return challengeStore
                        .issue(exchange, "login", username, challenge, config.origin(), config.rpId(), null)
                        .map(pending -> buildLoginOptions(config, challenge, list));
            });
        });
    }

    public Mono<LoginResult> verifyLogin(ServerWebExchange exchange, String credentialJson) {
        return runtimeConfig(exchange)
                .then(challengeStore.consume(exchange, "login"))
                .flatMap(pending -> {
                    var credentialId = extractCredentialId(credentialJson);
                    return repository
                            .findByCredentialId(credentialId)
                            .switchIfEmpty(Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除")))
                            .flatMap(credential -> {
                                var spec = credential.getSpec();
                                if (spec == null || !StringUtils.hasText(spec.getUsername())) {
                                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除"));
                                }
                                if (StringUtils.hasText(pending.username())
                                        && !pending.username().equals(spec.getUsername())) {
                                    // Do not reveal whether the supplied username exists.
                                    return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除"));
                                }
                                return Mono.fromCallable(() -> verifyLoginCrypto(pending, credential, credentialJson))
                                        .subscribeOn(Schedulers.boundedElastic())
                                        .onErrorMap(error -> !(error instanceof PasskeyException), error -> {
                                            log.debug(
                                                    "Passkey assertion verification failed: {}",
                                                    error.getClass().getSimpleName());
                                            return new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥验证失败，请重试");
                                        })
                                        .flatMap(authenticationData -> repository
                                                .markUsed(
                                                        credential,
                                                        authenticationData
                                                                .getAuthenticatorData()
                                                                .getSignCount())
                                                .onErrorResume(error -> {
                                                    log.warn(
                                                            "Failed to update passkey usage: {}",
                                                            error.getClass().getSimpleName());
                                                    return Mono.just(credential);
                                                })
                                                .thenReturn(new LoginResult(spec.getUsername())));
                            });
                });
    }

    public Mono<List<Map<String, Object>>> listCredentials(String username) {
        return repository
                .listByUsername(username)
                .sort((a, b) -> compareInstants(
                        b.getSpec() == null ? null : b.getSpec().getCreatedAt(),
                        a.getSpec() == null ? null : a.getSpec().getCreatedAt()))
                .map(this::toSummary)
                .collectList();
    }

    public Mono<Void> renameCredential(String username, String id, String rawName) {
        var name = normalizeName(rawName, null);
        if (!StringUtils.hasText(name)) {
            return Mono.error(new PasskeyException(HttpStatus.BAD_REQUEST, "名称不能为空"));
        }
        return ownedCredential(username, id)
                .flatMap(credential -> repository.rename(credential, name))
                .then();
    }

    public Mono<Void> deleteCredential(String username, String id) {
        return ownedCredential(username, id).flatMap(repository::delete).then();
    }

    private Mono<PasskeyCredential> ownedCredential(String username, String id) {
        return repository
                .fetchByName(id)
                .filter(credential -> credential.getSpec() != null
                        && username.equals(credential.getSpec().getUsername()))
                .switchIfEmpty(Mono.error(new PasskeyException(HttpStatus.NOT_FOUND, "通行密钥不存在")));
    }

    private VerifiedRegistration verifyRegistrationCrypto(
            PasskeyChallengeStore.PendingPasskeyChallenge pending, String credentialJson) {
        var serverProperty = ServerProperty.builder()
                .origin(new Origin(pending.origin()))
                .rpId(pending.rpId())
                .challenge(new DefaultChallenge(pending.challenge()))
                .build();
        var parameters = new RegistrationParameters(serverProperty, PUB_KEY_CRED_PARAMS, false, true);
        var registrationData = REGISTRATION_MANAGER.verify(credentialJson, parameters);
        var attestationObject = registrationData.getAttestationObject();
        if (attestationObject == null || attestationObject.getAuthenticatorData() == null) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥验证失败，请重试");
        }
        var authenticatorData = attestationObject.getAuthenticatorData();
        var attestedCredentialData = authenticatorData.getAttestedCredentialData();
        if (attestedCredentialData == null) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥验证失败，请重试");
        }
        var credentialIdBytes = attestedCredentialData.getCredentialId();
        if (credentialIdBytes == null
                || credentialIdBytes.length == 0
                || credentialIdBytes.length > MAX_CREDENTIAL_ID_BYTES) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效");
        }
        var attestationBytes = registrationData.getAttestationObjectBytes();
        if (attestationBytes == null || attestationBytes.length == 0) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥验证失败，请重试");
        }
        var transports = registrationData.getTransports();
        return new VerifiedRegistration(
                Base64UrlUtil.encodeToString(credentialIdBytes),
                Base64UrlUtil.encodeToString(attestationBytes),
                authenticatorData.getSignCount(),
                serializeTransports(transports),
                aaguidOf(attestedCredentialData));
    }

    private com.webauthn4j.data.AuthenticationData verifyLoginCrypto(
            PasskeyChallengeStore.PendingPasskeyChallenge pending,
            PasskeyCredential credential,
            String credentialJson) {
        var spec = credential.getSpec();
        var credentialIdBytes = decodeCredentialId(spec.getCredentialId());
        var attestationObject = ATTESTATION_OBJECT_CONVERTER.convert(spec.getAttestationObject());
        if (attestationObject == null
                || attestationObject.getAuthenticatorData() == null
                || attestationObject.getAuthenticatorData().getAttestedCredentialData() == null) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效，请重新添加");
        }
        var attestedCredentialData = attestationObject.getAuthenticatorData().getAttestedCredentialData();
        var record = new CredentialRecordImpl(
                null,
                null,
                null,
                null,
                spec.getSignCount(),
                attestedCredentialData,
                null,
                null,
                null,
                parseTransports(spec.getTransports()));
        var serverProperty = ServerProperty.builder()
                .origin(new Origin(pending.origin()))
                .rpId(pending.rpId())
                .challenge(new DefaultChallenge(pending.challenge()))
                .build();
        var parameters = new AuthenticationParameters(serverProperty, record, List.of(credentialIdBytes), false, true);
        var authenticationData = AUTHENTICATION_MANAGER.verify(credentialJson, parameters);
        var userHandle = authenticationData.getUserHandle();
        if (userHandle != null && !Arrays.equals(userHandle, userHandleOf(spec.getUsername()))) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥与当前账号不匹配");
        }
        return authenticationData;
    }

    private Map<String, Object> buildRegistrationOptions(
            RuntimeConfig config, String username, String challenge, List<PasskeyCredential> existing) {
        var user = new LinkedHashMap<String, Object>();
        user.put("id", Base64UrlUtil.encodeToString(userHandleOf(username)));
        user.put("name", username);
        user.put("displayName", username);

        var excludeCredentials = new ArrayList<Map<String, Object>>();
        for (var credential : existing) {
            if (credential.getSpec() == null
                    || !StringUtils.hasText(credential.getSpec().getCredentialId())) {
                continue;
            }
            var item = new LinkedHashMap<String, Object>();
            item.put("type", "public-key");
            item.put("id", credential.getSpec().getCredentialId());
            var transports = splitTransports(credential.getSpec().getTransports());
            if (!transports.isEmpty()) {
                item.put("transports", transports);
            }
            excludeCredentials.add(item);
        }

        var authenticatorSelection = new LinkedHashMap<String, Object>();
        authenticatorSelection.put("residentKey", "preferred");
        authenticatorSelection.put("userVerification", "preferred");

        var rp = new LinkedHashMap<String, Object>();
        rp.put("name", config.rpName());
        rp.put("id", config.rpId());

        var options = new LinkedHashMap<String, Object>();
        options.put("challenge", challenge);
        options.put("rp", rp);
        options.put("user", user);
        options.put("pubKeyCredParams", PUB_KEY_CRED_PARAM_JSON);
        options.put("timeout", 60_000);
        options.put("attestation", "none");
        options.put("authenticatorSelection", authenticatorSelection);
        options.put("excludeCredentials", excludeCredentials);
        return options;
    }

    private Map<String, Object> buildLoginOptions(
            RuntimeConfig config, String challenge, List<PasskeyCredential> credentials) {
        var allowCredentials = new ArrayList<Map<String, Object>>();
        for (var credential : credentials) {
            if (credential.getSpec() == null
                    || !StringUtils.hasText(credential.getSpec().getCredentialId())) {
                continue;
            }
            var item = new LinkedHashMap<String, Object>();
            item.put("type", "public-key");
            item.put("id", credential.getSpec().getCredentialId());
            var transports = splitTransports(credential.getSpec().getTransports());
            if (!transports.isEmpty()) {
                item.put("transports", transports);
            }
            allowCredentials.add(item);
        }
        var options = new LinkedHashMap<String, Object>();
        options.put("challenge", challenge);
        options.put("rpId", config.rpId());
        options.put("timeout", 60_000);
        options.put("userVerification", "preferred");
        options.put("allowCredentials", allowCredentials);
        return options;
    }

    private Map<String, Object> toSummary(PasskeyCredential credential) {
        var spec = credential.getSpec();
        var summary = new LinkedHashMap<String, Object>();
        summary.put(
                "id",
                credential.getMetadata() == null
                        ? null
                        : credential.getMetadata().getName());
        summary.put("name", spec == null ? "" : spec.getName());
        summary.put(
                "createdAt",
                spec == null || spec.getCreatedAt() == null
                        ? null
                        : spec.getCreatedAt().toString());
        summary.put(
                "lastUsedAt",
                spec == null || spec.getLastUsedAt() == null
                        ? null
                        : spec.getLastUsedAt().toString());
        summary.put("transports", spec == null ? List.of() : splitTransports(spec.getTransports()));
        summary.put("aaguid", spec == null ? null : spec.getAaguid());
        return summary;
    }

    private URI resolveSiteUri(ServerWebExchange exchange) {
        try {
            var configured = externalUrlSupplier.getRaw();
            if (configured != null) {
                return configured.toURI();
            }
        } catch (Exception error) {
            log.debug(
                    "Unable to read configured site external URL: {}",
                    error.getClass().getSimpleName());
        }
        var requestUri = exchange.getRequest().getURI();
        var scheme = requestUri.getScheme();
        if (!StringUtils.hasText(scheme)) {
            scheme = "https";
        }
        var host = requestUri.getHost();
        var port = requestUri.getPort();
        if (!StringUtils.hasText(host)) {
            var hostHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.HOST);
            if (StringUtils.hasText(hostHeader)) {
                var trimmed = hostHeader.trim();
                var colon = trimmed.lastIndexOf(':');
                if (colon > 0 && trimmed.indexOf(']') < colon) {
                    host = trimmed.substring(0, colon);
                    try {
                        port = Integer.parseInt(trimmed.substring(colon + 1));
                    } catch (NumberFormatException ignored) {
                        port = -1;
                    }
                } else {
                    host = trimmed;
                }
            }
        }
        if (!StringUtils.hasText(host)) {
            throw new IllegalArgumentException("Unable to determine site host");
        }
        return URI.create(scheme + "://" + host + (port > 0 ? ":" + port : ""));
    }

    private static String buildOrigin(String scheme, URI siteUri) {
        var host = siteUri.getHost();
        var port = siteUri.getPort();
        var defaultPort = "https".equals(scheme) ? 443 : 80;
        var authority = host + (port > 0 && port != defaultPort ? ":" + port : "");
        return scheme + "://" + authority;
    }

    private static boolean isLocalhost(String host) {
        return "localhost".equals(host) || "127.0.0.1".equals(host) || "::1".equals(host);
    }

    private static boolean isIpAddress(String host) {
        if (host.contains(":")) {
            return true;
        }
        return host.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private static String newChallenge() {
        var bytes = new byte[CHALLENGE_BYTES];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64UrlUtil.encodeToString(bytes);
    }

    private static byte[] userHandleOf(String username) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(username.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static String extractCredentialId(String credentialJson) {
        try {
            var root = JSON.readTree(credentialJson);
            var value = text(root, "rawId");
            if (value == null) {
                value = text(root, "id");
            }
            if (value == null) {
                throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除");
            }
            return Base64UrlUtil.encodeToString(decodeCredentialId(value));
        } catch (PasskeyException error) {
            throw error;
        } catch (Exception error) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除");
        }
    }

    private static byte[] decodeCredentialId(String value) {
        if (!StringUtils.hasText(value)) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除");
        }
        try {
            var bytes = Base64UrlUtil.decode(value);
            if (bytes == null || bytes.length == 0 || bytes.length > MAX_CREDENTIAL_ID_BYTES) {
                throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除");
            }
            return bytes;
        } catch (PasskeyException error) {
            throw error;
        } catch (IllegalArgumentException error) {
            throw new PasskeyException(HttpStatus.BAD_REQUEST, "通行密钥无效或已被删除");
        }
    }

    private static String text(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        var value = node.get(field);
        if (value == null || value.isNull() || !value.isString()) {
            return null;
        }
        var text = value.asString();
        return StringUtils.hasText(text) ? text.trim() : null;
    }

    private static Map<String, Object> credentialParam(int alg) {
        var map = new LinkedHashMap<String, Object>();
        map.put("type", "public-key");
        map.put("alg", alg);
        return map;
    }

    private static String serializeTransports(Set<AuthenticatorTransport> transports) {
        if (transports == null || transports.isEmpty()) {
            return "";
        }
        return String.join(
                ",", transports.stream().map(AuthenticatorTransport::getValue).toList());
    }

    private static List<String> splitTransports(String value) {
        if (!StringUtils.hasText(value)) {
            return List.of();
        }
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(StringUtils::hasText)
                .distinct()
                .toList();
    }

    private static Set<AuthenticatorTransport> parseTransports(String value) {
        var list = splitTransports(value);
        if (list.isEmpty()) {
            return null;
        }
        return list.stream().map(AuthenticatorTransport::create).collect(java.util.stream.Collectors.toSet());
    }

    private static String aaguidOf(AttestedCredentialData data) {
        try {
            var aaguid = data.getAaguid();
            return aaguid == null || aaguid.getValue() == null
                    ? ""
                    : aaguid.getValue().toString();
        } catch (Exception error) {
            return "";
        }
    }

    private static String normalizeName(String rawName, String fallback) {
        var name = trimToEmpty(rawName);
        if (!StringUtils.hasText(name)) {
            name = fallback;
        }
        if (name == null) {
            return null;
        }
        if (name.length() > MAX_NAME_LENGTH) {
            name = name.substring(0, MAX_NAME_LENGTH);
        }
        return name;
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }

    private static int compareInstants(Instant a, Instant b) {
        if (a == null && b == null) {
            return 0;
        }
        if (a == null) {
            return -1;
        }
        if (b == null) {
            return 1;
        }
        return a.compareTo(b);
    }

    public record RuntimeConfig(String origin, String rpId, String rpName) {}

    public record LoginResult(String username) {}

    private record VerifiedRegistration(
            String credentialId, String attestationObject, long signCount, String transports, String aaguid) {}
}
