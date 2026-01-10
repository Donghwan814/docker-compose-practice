package com.MT.laos.controller;
import com.MT.laos.DAO.User;
import com.MT.laos.DAO.Provider;
import com.MT.laos.DTO.AuthTokensDTO;
import com.MT.laos.DTO.LocalLoginDTO;
import com.MT.laos.DTO.RegisterDTO;
import com.MT.laos.repository.UserRepository;
import com.MT.laos.service.JwtService;
import com.MT.laos.service.LocalLoginService;
import com.MT.laos.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.util.Optional;

/**
 * ✅ 로그인/회원가입/로그아웃/회원탈퇴 등 "인증 관련 HTTP 엔드포인트"를 모아 둔 컨트롤러
 *
 * 이 컨트롤러는 크게 네 가지 역할을 수행한다.
 *
 *  1) 로컬 로그인 (ID/PW 기반)
 *     - POST /login
 *     - RequestBody : LocalLoginDTO(localId, password)
 *     - Service : LocalLoginService.localLogin(...)
 *     - Result  : AuthTokensDTO(AccessToken, RefreshToken) 을 JSON 으로 반환
 *
 *  2) 회원가입
 *     - POST /register
 *     - RequestBody : RegisterDTO(localId, password, nickname, email)
 *     - Service : UserService.registerUser(...)
 *
 *  3) 로그아웃
 *     - POST /logout
 *     - HTTP Header 의 JWT AccessToken 을 이용해 현재 사용자를 식별
 *     - JwtService / UserRepository 를 이용해 DB에 저장된 RefreshToken 을 삭제하여 "서버 측 로그아웃" 처리
 *
 *  4) 회원탈퇴
 *     - DELETE /delete/user
 *     - Header 의 AccessToken 으로 사용자 식별 → UserService.deleteUser(...) 로 실제 삭제
     *
     *  5) 토큰 재발급 (/refreshtoken)
     *     - POST /refreshtoken
     *     - Header 의 RefreshToken 으로 사용자 식별 → 새로운 AT/RT 발급 + DB 에 RT 업데이트
 *
 * 전체 흐름 관점에서 보면:
 *   - "로그인 / 소셜 로그인" 에서 JWT(AT/RT)를 발급한다.
 *   - 이후 모든 보호된 API 는 JwtAuthenticationFilter + JwtService 를 통해 AT로 인증을 수행한다.
 *   - "로그아웃 / 회원탈퇴" 요청은 이 컨트롤러가 받고, JwtService + UserService 를 이용해 RT 삭제 또는 유저 삭제를 처리한다.
 */
@RestController
@RequiredArgsConstructor
@Slf4j
public class LoginController {

    // 로컬 로그인(아이디/비밀번호) 관련 비즈니스 로직
    private final LocalLoginService loginService;

    // 회원가입 / 회원정보 수정 / 탈퇴 등 사용자 관리 로직
    private final UserService userService;

    // JWT 생성/검증/추출 로직 (다른 여러 컴포넌트에서 공통으로 사용)
    private final JwtService jwtService;

    // 사용자 DB 조회/저장용 JPA Repository
    private final UserRepository userRepository;

    @GetMapping("/login") // 로컬 로그인 페이지
    public String loginpage() {
        return "login page";
    }

    /**
     * 로컬 로그인 처리 엔드포인트
     *
     * 1. 클라이언트가 JSON Body 로 localId / password 를 전송한다.
     * 2. LocalLoginService.localLogin(...) 이 실제 인증을 수행한다.
     * 3. 인증 성공 시 JWT AccessToken / RefreshToken 을 담은 AuthTokensDTO 를 반환한다.
     * 4. 실패 시 401(UNAUTHORIZED) + 에러 메시지를 내려준다.
     */
    @PostMapping("/login") // 로컬 로그인 처리 (JSON)
    public ResponseEntity<?> login(@RequestBody LocalLoginDTO localLoginDTO) {
        Optional<AuthTokensDTO> tokens = loginService.localLogin(localLoginDTO);
        return tokens.<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity
                        .status(HttpStatus.UNAUTHORIZED)
                        .body("아이디 또는 비밀번호가 올바르지 않습니다."));
    }

    @GetMapping("/register") // 회원가입 페이지
    public String registerpage() {
        return "register page";
    }

    /**
     * 회원가입 처리 엔드포인트
     *
     * - ID / 닉네임 / 이메일 중복 체크는 UserService 내부에서 수행한다.
     * - 성공 시 201 Created 와 함께 "/login" 로 이동할 수 있도록 Location 헤더를 세팅한다.
     */
    @PostMapping("/register") // 회원가입 처리
    @ResponseBody
    public ResponseEntity<?> register(@RequestBody RegisterDTO registerDTO) {
        try {
            userService.registerUser(registerDTO);
            return ResponseEntity.created(URI.create("/login")).build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(e.getMessage());
        }
    }

    /**
     * 로그아웃 엔드포인트
     * - JWT 토큰을 헤더에서 추출하여 사용자 식별
     * - DB에서 RefreshToken을 삭제하여 로그아웃 처리
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        log.info("[LOGOUT] POST /logout 요청 도착");

        // 1. 헤더에서 AccessToken 추출
        Optional<String> accessTokenOptional = jwtService.extractAccessToken(request);
        if (accessTokenOptional.isEmpty()) {
            log.warn("[LOGOUT] AccessToken 없음");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 필요합니다.");
        }

        String accessToken = accessTokenOptional.get();

        // 2. 토큰 유효성 검사
        if (!jwtService.isTokenValid(accessToken)) {
            log.warn("[LOGOUT] 토큰 유효성 검사 실패");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 만료되었거나 유효하지 않습니다.");
        }

        // 3. AccessToken에서 사용자 찾기 (로컬 → 소셜 순서로 시도)
        User user = null;

        // 3-1) 로컬 로그인: userNum으로 찾기
        Optional<Integer> userNumClaim = jwtService.extractUserNum(accessToken);
        if (userNumClaim.isPresent()) {
            Integer userNum = userNumClaim.get();
            log.info("[LOGOUT] userNum으로 사용자 조회 시도: {}", userNum);
            user = userRepository.findByUserNum(userNum).orElse(null);
            if (user != null) {
                log.info("[LOGOUT] userNum으로 사용자 찾음: {}", user.getUserNum());
                // RefreshToken 삭제
                jwtService.deleteRefreshTokenByUserNum(userNum);
                return ResponseEntity.ok("로그아웃이 완료되었습니다.");
            }
        }

        // 3-2) 소셜 로그인: email + provider로 찾기
        if (user == null) {
            Optional<String> emailClaim = jwtService.extractEmail(accessToken);
            Optional<com.MT.laos.DAO.Provider> providerClaim = jwtService.extractProvider(accessToken);

            if (emailClaim.isPresent() && providerClaim.isPresent()) {
                String email = emailClaim.get();
                com.MT.laos.DAO.Provider provider = providerClaim.get();
                log.info("[LOGOUT] email + provider로 사용자 조회 시도: {}, {}", email, provider);
                user = userRepository.findByEmailAndProvider(email, provider.name()).orElse(null);
                if (user != null) {
                    log.info("[LOGOUT] email + provider로 사용자 찾음: {}", user.getUserNum());
                    // RefreshToken 삭제
                    jwtService.deleteRefreshToken(email, provider);
                    return ResponseEntity.ok("로그아웃이 완료되었습니다.");
                }
            }
        }

        // 토큰은 유효하지만 해당하는 사용자를 찾지 못한 경우
        log.warn("[LOGOUT] 토큰은 있지만 DB에서 사용자를 찾지 못함");
        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED)
                .body("사용자 정보를 찾을 수 없습니다.");
    }

    /**
     * 회원탈퇴 엔드포인트
     * - JWT 토큰을 헤더에서 추출하여 사용자 식별
     * - 해당 사용자를 DB에서 삭제
     */
    @DeleteMapping("/delete/user")
    public ResponseEntity<?> deleteUser(HttpServletRequest request) {
        log.info("===========================================");
        log.info("[DELETE] DELETE /delete/user 요청 도착");
        log.info("[DELETE] Request Method: {}", request.getMethod());
        log.info("[DELETE] Request URI: {}", request.getRequestURI());
        log.info("===========================================");

        // 1. 헤더에서 AccessToken 추출
        Optional<String> accessTokenOptional = jwtService.extractAccessToken(request);
        if (accessTokenOptional.isEmpty()) {
            log.warn("[DELETE] AccessToken 없음");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 필요합니다.");
        }

        String accessToken = accessTokenOptional.get();

        // 2. 토큰 유효성 검사
        if (!jwtService.isTokenValid(accessToken)) {
            log.warn("[DELETE] 토큰 유효성 검사 실패");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 만료되었거나 유효하지 않습니다.");
        }

        // 3. AccessToken에서 사용자 찾기 (로컬 → 소셜 순서로 시도)
        User user = null;
        Integer userNum = null;

        // 3-1) 로컬 로그인: userNum으로 찾기
        Optional<Integer> userNumClaim = jwtService.extractUserNum(accessToken);
        if (userNumClaim.isPresent()) {
            userNum = userNumClaim.get();
            log.info("[DELETE] userNum으로 사용자 조회 시도: {}", userNum);
            user = userRepository.findByUserNum(userNum).orElse(null);
            if (user != null) {
                log.info("[DELETE] userNum으로 사용자 찾음: {}", user.getUserNum());
            }
        }

        // 3-2) 소셜 로그인: email + provider로 찾기
        if (user == null) {
            Optional<String> emailClaim = jwtService.extractEmail(accessToken);
            Optional<com.MT.laos.DAO.Provider> providerClaim = jwtService.extractProvider(accessToken);

            if (emailClaim.isPresent() && providerClaim.isPresent()) {
                String email = emailClaim.get();
                String provider = providerClaim.get().name();
                log.info("[DELETE] email + provider로 사용자 조회 시도: {}, {}", email, provider);
                user = userRepository.findByEmailAndProvider(email, provider).orElse(null);
                if (user != null) {
                    userNum = user.getUserNum();
                    log.info("[DELETE] email + provider로 사용자 찾음: {}", userNum);
                }
            }
        }

        // 토큰은 유효하지만 해당하는 사용자를 찾지 못한 경우
        if (user == null || userNum == null) {
            log.warn("[DELETE] 토큰은 있지만 DB에서 사용자를 찾지 못함");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("사용자 정보를 찾을 수 없습니다.");
        }

        // 4. 회원탈퇴 처리
        try {
            userService.deleteUser(userNum);
            log.info("[DELETE] 회원탈퇴 완료: userNum = {}", userNum);
            
            // 삭제 확인
            boolean stillExists = userRepository.findByUserNum(userNum).isPresent();
            if (stillExists) {
                log.error("[DELETE] 삭제 후에도 사용자가 여전히 존재합니다: userNum = {}", userNum);
                return ResponseEntity
                        .status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body("회원탈퇴 처리 중 오류가 발생했습니다.");
            }
            
            return ResponseEntity.ok("회원탈퇴가 완료되었습니다.");
        } catch (IllegalArgumentException e) {
            log.error("[DELETE] 회원탈퇴 실패: {}", e.getMessage());
            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body(e.getMessage());
        } catch (IllegalStateException e) {
            log.error("[DELETE] 회원탈퇴 실패: {}", e.getMessage());
            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(e.getMessage());
        } catch (Exception e) {
            log.error("[DELETE] 회원탈퇴 중 예외 발생: {}", e.getMessage(), e);
            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("회원탈퇴 중 오류가 발생했습니다: " + e.getMessage());
        }
    }

    /**
     * ✅ RefreshToken 으로 새로운 AccessToken / RefreshToken 을 발급하는 엔드포인트
     *
     * 전체 흐름:
     *  1) 클라이언트는 AccessToken 이 만료되었을 때,
     *     Header 에 RefreshToken 을 담아서 POST /refreshtoken 으로 요청을 보낸다.
     *
     *     - 예시 헤더:
     *       Authorization-refresh: Bearer <RefreshToken>
     *
     *  2) 서버는 헤더에서 RefreshToken 을 추출하고, JWT 형식/서명을 검증한다.
     *  3) DB 에 저장된 user.refresh_token 과 비교하여 일치하는 사용자를 찾는다.
     *  4) 일치하면:
     *      - 새로운 AccessToken / RefreshToken 을 생성
     *      - 새로운 RefreshToken 을 DB 에 저장 (기존 RT 는 더 이상 사용 불가)
     *      - 두 토큰을 AuthTokensDTO 로 JSON 응답
     *
     *  5) 클라이언트는 응답에서 새 AT/RT 를 저장하고, 이후 요청부터 새 AT 를 사용한다.
     */
    @PostMapping("/refreshtoken")
    public ResponseEntity<?> refreshToken(HttpServletRequest request) {
        log.info("[TOKEN] POST /refreshtoken 요청 도착");

        // 1. 헤더에서 RefreshToken 추출
        Optional<String> refreshTokenOptional = jwtService.extractRefreshToken(request);
        if (refreshTokenOptional.isEmpty()) {
            log.warn("[TOKEN] RefreshToken 없음. 헤더 이름들: {}, {}", jwtService.getRefreshHeader(), jwtService.getAccessHeader());
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("RefreshToken이 필요합니다. 헤더 'Authorization: Bearer <RefreshToken>' 형태로 전송해주세요.");
        }

        String refreshToken = refreshTokenOptional.get();

        // 2. RefreshToken 형식/서명 검증
        if (!jwtService.isTokenValid(refreshToken)) {
            log.warn("[TOKEN] 유효하지 않은 RefreshToken");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("유효하지 않은 RefreshToken 입니다. 다시 로그인 해주세요.");
        }

        // 3. DB 에 저장된 RefreshToken 과 비교하여 사용자 조회
        Optional<User> optionalUser = userRepository.findByRefreshToken(refreshToken);
        if (optionalUser.isEmpty()) {
            log.warn("[TOKEN] DB에 일치하는 RefreshToken 이 없습니다. 이미 로그아웃되었거나 탈퇴한 사용자일 수 있습니다.");
            return ResponseEntity
                    .status(HttpStatus.FORBIDDEN)
                    .body("RefreshToken 정보가 유효하지 않습니다. 다시 로그인 해주세요.");
        }

        User user = optionalUser.get();
        log.info("[TOKEN] RefreshToken 으로 사용자 확인: userNum = {}, provider = {}",
                user.getUserNum(), user.getProvider());

        // 4. 새로운 RT/AT 발급
        String newRefreshToken = jwtService.createRefreshToken();
        String providerStr = user.getProvider();
        String newAccessToken;

        if (providerStr == null || providerStr.equalsIgnoreCase("LOCAL")) {
            // 로컬 로그인: userNum 기반 AT 발급
            newAccessToken = jwtService.createAccessTokenByUserNum(user.getUserNum());
            jwtService.updateRefreshTokenByUserNum(user.getUserNum(), newRefreshToken);
        } else {
            // 소셜 로그인: email + provider 기반 AT 발급
            newAccessToken = jwtService.createAccessToken(user.getEmail(), providerStr);
            try {
                Provider providerEnum = Provider.valueOf(providerStr);
                jwtService.updateRefreshToken(user.getEmail(), providerEnum, newRefreshToken);
            } catch (IllegalArgumentException e) {
                log.error("[TOKEN] 지원하지 않는 provider 값입니다: {}", providerStr);
                return ResponseEntity
                        .status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body("토큰 재발급 처리 중 오류가 발생했습니다. 관리자에게 문의해주세요.");
            }
        }

        log.info("[TOKEN] 새 AT/RT 발급 완료: userNum = {}", user.getUserNum());

        // 5. 새 토큰들을 클라이언트에게 JSON 형태로 반환
        return ResponseEntity.ok(new AuthTokensDTO(newAccessToken, newRefreshToken));
    }

}
