package com.MT.laos.service;

import com.MT.laos.DAO.Provider;
import com.MT.laos.DAO.User;
import com.MT.laos.DTO.AuthTokensDTO;
import com.MT.laos.repository.UserRepository;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.util.Date;

/**
 * ✅ Google OAuth2 "인가 코드(authorization_code)" 기반 로그인 전체 플로우를 담당하는 서비스
 *
 * 이 서비스는 한 번의 메서드 호출(loginWithCode)로 다음 일을 모두 처리한다.
 *
 *  1) 프론트에서 받은 인가코드(code)를 이용해 Google 토큰 엔드포인트에 access_token 을 요청한다.
 *  2) 받은 access_token 으로 Google UserInfo API 를 호출하여 사용자 정보를 가져온다.
 *  3) 이메일 + provider(GOOGLE) 기준으로 우리 DB 에 사용자가 존재하는지 조회하고,
 *     - 없으면 신규 User 엔티티를 생성/저장한다.
 *  4) 최종적으로 우리 서버 전용 JWT AccessToken / RefreshToken 을 생성한다.
 *  5) RefreshToken 은 User 엔티티에 저장하여 DB 에 반영하고,
 *     두 토큰을 AuthTokensDTO 에 담아서 컨트롤러에 반환한다.
 *
 * 즉,
 *  - "Google 이 발급한 access_token" 을
 *  - "우리 서버 전용 JWT AT/RT" 로 변환해 주는 핵심 비즈니스 로직이다.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class GoogleOAuthService {

    private final RestTemplate restTemplate;
    private final JwtService jwtService;
    private final UserRepository userRepository;

    @Value("${spring.security.oauth2.client.registration.google.client-id}")
    private String clientId;

    @Value("${spring.security.oauth2.client.registration.google.client-secret}")
    private String clientSecret;

    // Google 로그인 시 사용한 redirect_uri (application.yml 에 설정)
    @Value("${spring.security.oauth2.client.registration.google.redirect-uri}")
    private String redirectUri;

    // Google 표준 엔드포인트 (설정으로 뺄 수도 있지만, 기본값으로 사용)
    private static final String GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
    private static final String GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo";

    /**
     * 인가 코드 기반 Google 로그인 전체 플로우 (외부에서는 이 메서드만 호출하면 된다)
     */
    public AuthTokensDTO loginWithCode(String code) {
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("인가 코드(code)가 필요합니다.");
        }

        // 1. 인가 코드로 Google 토큰 요청 (redirect_uri 포함)
        GoogleTokenResponse googleToken = requestGoogleToken(code, redirectUri);

        if (googleToken.getAccessToken() == null || googleToken.getAccessToken().isBlank()) {
            throw new IllegalStateException("Google 토큰 응답에 access_token 이 없습니다.");
        }

        // 2. Google 사용자 정보 조회
        GoogleUserResponse googleUser = requestGoogleUserInfo(googleToken.getAccessToken());

        if (googleUser.getEmail() == null || googleUser.getEmail().isBlank()) {
            throw new IllegalStateException("Google 사용자 정보에 이메일이 없습니다.");
        }

        // 3. User 엔티티 조회/생성
        User user = getOrCreateUser(googleUser);

        // 4. 우리 서버 JWT AT/RT 발급 (프론트에서 사용할 자체 토큰)
        String accessToken = jwtService.createAccessToken(user.getEmail(), Provider.GOOGLE.name());
        String refreshToken = jwtService.createRefreshToken();
        jwtService.updateRefreshToken(user.getEmail(), Provider.GOOGLE, refreshToken);

        // 토큰 문자열은 로그에 남기지 않고, 어떤 사용자인지만 기록
        log.info("[Google OAuth] 소셜 로그인 처리 완료: email={}, provider={}", user.getEmail(), user.getProvider());

        return new AuthTokensDTO(accessToken, refreshToken);
    }

    /**
     * 1) 인가 코드로 Google 토큰 엔드포인트 호출
     */
    private GoogleTokenResponse requestGoogleToken(String code, String redirectUri) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add("grant_type", "authorization_code");
        params.add("client_id", clientId);
        params.add("client_secret", clientSecret);
        params.add("redirect_uri", redirectUri);
        params.add("code", code);

        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(params, headers);

        try {
            ResponseEntity<GoogleTokenResponse> response =
                    restTemplate.postForEntity(GOOGLE_TOKEN_URL, request, GoogleTokenResponse.class);

            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                log.warn("[Google OAuth] 토큰 발급 실패. status={}", response.getStatusCode());
                throw new IllegalStateException("Google 토큰 발급에 실패했습니다.");
            }

            return response.getBody();
        } catch (RestClientException e) {
            /**
             * 여기로 들어오는 경우 예시
             *  - client_id / client_secret 이 잘못되었거나,
             *  - redirect_uri 가 구글 콘솔 설정값과 다르거나,
             *  - code 가 이미 한 번 사용되어 더 이상 유효하지 않은 경우 등
             *
             * 구글 토큰 엔드포인트가 4xx/5xx 를 응답하면 Spring 이 HttpClientErrorException / HttpServerErrorException 을 던지는데,
             * 둘 다 RestClientException 의 하위 타입이다.
             *
             * 401 이면 "클라이언트 자격 증명 오류" 가능성이 가장 높으므로, 학생들이 디버깅하기 쉽도록 메시지를 분리해서 내려준다.
             */
            if (e instanceof org.springframework.web.client.HttpClientErrorException httpEx
                    && httpEx.getStatusCode() == org.springframework.http.HttpStatus.UNAUTHORIZED) {
                log.error("[Google OAuth] 토큰 발급 HTTP 통신 오류(401 Unauthorized). client_id / client_secret / redirect_uri 를 확인하세요.", e);
                throw new IllegalStateException("Google 토큰 발급이 401(Unauthorized) 로 거절되었습니다. " +
                        "Google Client ID / Secret 또는 redirect_uri 설정을 확인해주세요.", e);
            }

            // 그 외 invalid_request, redirect_uri_mismatch, 네트워크 오류 등
            log.error("[Google OAuth] 토큰 발급 HTTP 통신 오류: {}", e.getMessage(), e);
            throw new IllegalStateException("Google 토큰 발급 중 통신 오류가 발생했습니다: " + e.getMessage(), e);
        }
    }

    /**
     * 2) Google access_token 으로 사용자 정보 조회
     */
    private GoogleUserResponse requestGoogleUserInfo(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);

        HttpEntity<Void> request = new HttpEntity<>(headers);

        try {
            ResponseEntity<GoogleUserResponse> response = restTemplate.exchange(
                    GOOGLE_USERINFO_URL,
                    HttpMethod.GET,
                    request,
                    GoogleUserResponse.class
            );

            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                log.warn("[Google OAuth] 사용자 정보 조회 실패. status={}", response.getStatusCode());
                throw new IllegalStateException("Google 사용자 정보 조회에 실패했습니다.");
            }

            return response.getBody();
        } catch (RestClientException e) {
            log.error("[Google OAuth] 사용자 정보 조회 통신 오류: {}", e.getMessage(), e);
            throw new IllegalStateException("Google 사용자 정보 조회 중 통신 오류가 발생했습니다: " + e.getMessage(), e);
        }
    }

    /**
     * 3) 이메일 기준으로 사용자 조회, 없으면 신규 생성
     */
    private User getOrCreateUser(GoogleUserResponse googleUser) {
        String email = googleUser.getEmail();

        return userRepository.findByEmailAndProvider(email, Provider.GOOGLE.name())
                .orElseGet(() -> {
                    User newUser = User.builder()
                            .provider(Provider.GOOGLE.name())
                            .socialId(googleUser.getSub())
                            .nickname(googleUser.getName())
                            .email(email)
                            .createdAt(new Date())
                            .build();
                    return userRepository.save(newUser);
                });
    }

    /**
     * Google 토큰 응답 DTO
     */
    @Getter
    @Setter
    public static class GoogleTokenResponse {
        private String access_token;
        private String refresh_token;
        private String scope;
        private String token_type;
        private Integer expires_in;

        public String getAccessToken() {
            return access_token;
        }

        public String getRefreshToken() {
            return refresh_token;
        }
    }

    /**
     * Google 사용자 정보 DTO
     */
    @Getter
    @Setter
    public static class GoogleUserResponse {
        private String sub;
        private String name;
        private String given_name;
        private String family_name;
        private String picture;
        private String email;
        private boolean email_verified;
        private String locale;
    }
}


