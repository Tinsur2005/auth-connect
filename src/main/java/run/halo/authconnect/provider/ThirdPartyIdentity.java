package run.halo.authconnect.provider;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.util.StringUtils;

/**
 * Provider-independent user identity normalized from provider responses.
 *
 * <p>The email is only populated when it is verified by the provider. Non-OIDC OAuth2 users are treated as
 * email-verified by Halo core, so unverified values must never be exposed.
 */
public record ThirdPartyIdentity(
        String providerId,
        String subject,
        String username,
        String nickname,
        String avatarUrl,
        String email,
        boolean emailVerified,
        Map<String, Object> rawAttributes) {

    public OAuth2AuthenticationToken toAuthenticationToken() {
        Map<String, Object> attributes = new LinkedHashMap<>();
        if (rawAttributes != null) {
            attributes.putAll(rawAttributes);
        }
        attributes.put("sub", subject);
        attributes.put("id", subject);
        attributes.put("provider", providerId);
        if (StringUtils.hasText(username)) {
            attributes.put("login", username);
        }
        if (StringUtils.hasText(nickname)) {
            attributes.put("name", nickname);
            attributes.put("nickname", nickname);
        }
        if (StringUtils.hasText(avatarUrl)) {
            attributes.put("avatar_url", avatarUrl);
        }
        if (StringUtils.hasText(email) && emailVerified) {
            attributes.put("email", email);
        }
        List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_USER"));
        OAuth2User principal = new DefaultOAuth2User(authorities, attributes, "sub");
        return new OAuth2AuthenticationToken(principal, authorities, providerId);
    }
}
