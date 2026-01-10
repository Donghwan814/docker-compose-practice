package com.MT.laos.socialLogin.handler;

import com.MT.laos.DAO.Provider;
import com.MT.laos.DAO.User;
import com.MT.laos.repository.UserRepository;
import com.MT.laos.service.JwtService;
import com.MT.laos.socialLogin.userinfo.CustomOAuth2User;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * ✅ Spring Security 의 "브라우저 리다이렉트 기반" OAuth2 로그인 성공 후
 *    우리 서버의 JWT 를 발급해 주는 핸들러
 *
 * 동작 시점:
 *  - 사용자가 브라우저에서 /oauth2/authorization/google 로 이동
 *  - Google 로그인/동의 완료 → Spring Security 가 자동으로 사용자 정보를 가져옴
 *  - OAuth2 인증이 성공하면, 이 핸들러의 onAuthenticationSuccess 메서드가 호출된다.
 *
 * 이 클래스의 역할:
 *  1) Authentication 에 들어있는 CustomOAuth2User 를 꺼낸다.
 *  2) 이메일 + provider 기준으로 우리 DB 에 사용자가 있는지 다시 확인한다.
 *  3) 신규/기존 사용자 모두에게 JWT AccessToken / RefreshToken 을 발급하고,
 *     RefreshToken 을 DB 에 저장한다.
 *  4) 발급된 토큰은 HTTP 헤더(Authorization, Authorization-refresh)에 담아 프론트로 보낸다.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OAuth2LoginSuccessHandler implements AuthenticationSuccessHandler {

    // 소셜 로그인 사용자 정보를 저장/조회하기 위한 Repository
    private final UserRepository userRepository;

    // JWT AccessToken / RefreshToken 생성 및 RT 저장을 담당하는 서비스
    private final JwtService jwtService;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, ServletException {

        log.info("[OAuth2] 브라우저 리다이렉트 기반 소셜 로그인 성공");

        try {
            // 1. Security 컨텍스트에 저장된 인증 객체에서 우리 CustomOAuth2User 를 꺼낸다.
            CustomOAuth2User customOAuth2User = (CustomOAuth2User) authentication.getPrincipal();

            // 2. userRepository 에서 이메일 + provider 기준으로 사용자 존재 여부 확인
            User findUser = userRepository
                    .findByEmailAndProvider(customOAuth2User.getEmail(), customOAuth2User.getProvider())
                    .orElse(null);

            // 3. DB 에 사용자 정보가 없으면(최초 소셜 로그인)도, 일단 동일하게 JWT 를 발급한다.
            //    (추가 정보 입력/프로필 설정은 이후 별도 화면에서 처리할 수 있다.)
            if (findUser == null) {
                loginSuccess(response, customOAuth2User);
                response.sendRedirect("/");
                return;
            }

            // 4. 기존 사용자도 동일하게 JWT 를 재발급해 준다.
            loginSuccess(response, customOAuth2User);
            response.sendRedirect("/");

        } catch (Exception e) {
            log.error("OAuth2 로그인 성공 처리 중 오류가 발생했습니다.", e);
            response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "소셜 로그인 처리 중 오류가 발생했습니다.");
        }
    }

    /**
     * 실제 JWT AccessToken / RefreshToken 을 생성하고
     *  - 응답 헤더에 추가하고
     *  - DB 에 RefreshToken 을 저장하는 공통 메서드
     */
    private void loginSuccess(HttpServletResponse response, CustomOAuth2User customOAuth2User) throws IOException {
        // 토큰 생성 로직
        String accessToken = jwtService.createAccessToken(customOAuth2User.getEmail(), customOAuth2User.getProvider());
        String refreshToken = jwtService.createRefreshToken();

        // AT/RT 헤더 추가 및 DB 저장
        jwtService.sendRefreshToken(response, accessToken, refreshToken);
        jwtService.updateRefreshToken(
                customOAuth2User.getEmail(),
                Provider.valueOf(customOAuth2User.getProvider()),
                refreshToken
        );

        // 토큰 전체 문자열은 로그에 남기지 않고, 어떤 사용자인지만 기록
        log.info("[OAUTH2-LOGIN] email={}, socialType={} JWT 발급 완료",
                customOAuth2User.getEmail(), customOAuth2User.getProvider());
    }
}
