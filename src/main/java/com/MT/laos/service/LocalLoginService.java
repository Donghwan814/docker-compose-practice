package com.MT.laos.service;

import com.MT.laos.DTO.AuthTokensDTO;
import com.MT.laos.DTO.LocalLoginDTO;
import com.MT.laos.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

/**
 * ✅ 로컬(ID/PW) 로그인 도메인 로직을 담당하는 서비스
 *
 * - 컨트롤러에서는 HTTP 요청/응답만 처리하고,
 * - 실제 인증(아이디/비밀번호 검사, JWT 발급, RT 저장)은 이 서비스에서 담당한다.
 *
 * 전체 흐름 (로컬 로그인):
 *  1) LoginController.login(...) 이 LocalLoginDTO(localId, password)를 넘겨준다.
 *  2) 이 서비스가 DB에서 localId 로 사용자를 찾고, 비밀번호(BCrypt)를 검증한다.
 *  3) 검증 성공 시 JwtService 를 이용해 AccessToken / RefreshToken 을 생성한다.
 *  4) 생성한 RefreshToken 은 User 엔티티에 저장하여 DB에 업데이트한다.
 *  5) 두 토큰을 AuthTokensDTO 에 담아서 컨트롤러로 반환 → 컨트롤러는 그대로 JSON 으로 응답.
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class LocalLoginService {

    // 사용자 정보를 읽어오는 JPA Repository (localId / password 등 조회)
    private final UserRepository userRepository;

    // BCrypt 해시로 저장된 비밀번호를 검증하기 위한 인코더
    private final BCryptPasswordEncoder passwordEncoder;

    // JWT 생성 및 RefreshToken 저장을 담당하는 서비스
    private final JwtService jwtService;

    /**
     * 로컬 로그인 핵심 로직
     *
     * @param loginDTO 클라이언트에서 전달한 로그인 정보 (localId, password)
     * @return 로그인 성공 시 AccessToken / RefreshToken 을 담은 AuthTokensDTO(Optional)
     */
    @Transactional
    public Optional<AuthTokensDTO> localLogin(LocalLoginDTO loginDTO) { // 로그인 성공시 인증 토큰 반환함
        // 1. 필수 값 검증 (null 또는 공백이면 예외 발생 → 400 BAD_REQUEST 로 처리)
        if (loginDTO.getLocalId() == null || loginDTO.getPassword() == null
                || loginDTO.getLocalId().isBlank() || loginDTO.getPassword().isBlank()) {
            throw new IllegalArgumentException("아이디와 비밀번호를 입력하세요.");
        }

        // 2. DB 에서 localId 로 사용자 조회 → 비밀번호(BCrypt) 검증 → JWT 발급
        return userRepository.findByLocalId(loginDTO.getLocalId())
                // DB 에 저장된 해시 비밀번호와 사용자가 입력한 평문 비밀번호를 비교
                .filter(user -> passwordEncoder.matches(loginDTO.getPassword(), user.getPassword()))
                .map(user -> {
                    // 2-1. AccessToken 생성 (userNum 기반, 우리 서비스에서만 이해하는 내부 식별자)
                    String accessToken = jwtService.createAccessTokenByUserNum(user.getUserNum());
                    // 2-2. RefreshToken 생성 (랜덤한 JWT, DB 에만 저장)
                    String refreshToken = jwtService.createRefreshToken();
                    // 2-3. 생성된 RefreshToken 을 User 엔티티에 저장 후 DB 업데이트
                    jwtService.updateRefreshTokenByUserNum(user.getUserNum(), refreshToken);

                    log.info("로컬 로그인 성공! 유저 아이디 = {}, AT/RT 발급 완료", user.getLocalId());
                    // 2-4. 컨트롤러에게 전달할 DTO 생성 (클라이언트는 이 값을 저장/사용)
                    return new AuthTokensDTO(accessToken, refreshToken);
                });
    }
}
