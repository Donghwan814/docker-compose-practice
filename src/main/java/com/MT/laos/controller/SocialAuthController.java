package com.MT.laos.controller;

import com.MT.laos.DTO.AuthTokensDTO;
import com.MT.laos.DTO.GoogleAuthCodeDTO;
import com.MT.laos.service.GoogleOAuthService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * ✅ 구글 소셜 로그인 "인가 코드 방식"을 처리하는 컨트롤러
 *
 * 이 컨트롤러는 "프론트가 이미 구글에서 인가 코드(code)를 받은 상태"를 전제로 한다.
 *
 * 전체 흐름 요약:
 *  1) 프론트엔드에서 사용자가 Google 로그인 화면으로 이동하여 로그인 / 동의를 완료한다.
 *  2) Google 이 redirect_uri(예: http://localhost:5173/auth/callback) 로 돌아오면서 code 를 프론트에 전달한다.
 *  3) 프론트는 이 code 를 body 에 담아서 백엔드의 /oauth/callback/google 로 POST 요청을 보낸다.
 *  4) 이 컨트롤러는 code 를 그대로 서비스(GoogleOAuthService)에 넘긴다.
 *  5) 서비스는 code 로 Google 토큰/사용자 정보를 조회한 뒤, 우리 서버용 JWT AccessToken / RefreshToken 을 발급하여 반환한다.
 *
 * 정리하면,
 *  - "프론트 ↔ Google" 사이에서 받은 code 를
 *  - "프론트 ↔ 우리 백엔드" 사이의 JWT(AT/RT)로 바꿔주는 진입점 역할을 한다.
 */
@RestController
    @RequestMapping("/oauth")
    @RequiredArgsConstructor
    @Slf4j
    public class SocialAuthController {

        private final GoogleOAuthService googleOAuthService;

        @PostMapping("/callback/google")
        public ResponseEntity<?> googleLogin(@RequestBody GoogleAuthCodeDTO dto) {
            try {
            // 1. 프론트에서 code 를 제대로 보냈는지 여부만 간단히 로그로 남긴다.
            log.info("[Google OAuth] /oauth/callback/google 요청 수신, code 수신 여부 = {}", dto.getCode() != null);

            // 2. 실제 Google 연동 및 JWT 발급 로직은 서비스 계층에서 모두 처리한다.
                AuthTokensDTO tokens = googleOAuthService.loginWithCode(dto.getCode());

            // 3. 서비스에서 정상적으로 AT/RT 를 발급하면 그대로 프론트에 JSON 으로 반환한다.
                return ResponseEntity.ok(tokens);
            } catch (IllegalArgumentException e) {
                // 클라이언트가 잘못된 요청을 보낸 경우 (code 없음/형식 오류 등)
                log.warn("[Google OAuth] 잘못된 요청: {}", e.getMessage());
                return ResponseEntity.badRequest().body(e.getMessage());
            } catch (IllegalStateException e) {
                // 구글 응답 오류, 토큰 교환 실패 등 비즈니스 예외
                log.warn("[Google OAuth] 토큰 교환/사용자 조회 실패: {}", e.getMessage());
                return ResponseEntity.badRequest().body(e.getMessage());
            } catch (Exception e) {
                // 여기까지 오는 것은 예기치 못한 서버 내부 오류
                log.error("[Google OAuth] 소셜 로그인 처리 중 예기치 못한 오류", e);
                // 상태 코드를 400으로 내려서 항상 클라이언트가 상세 메시지를 볼 수 있게 함
                return ResponseEntity.badRequest()
                        .body("UNEXPECTED_SERVER_ERROR: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            }
        }
}