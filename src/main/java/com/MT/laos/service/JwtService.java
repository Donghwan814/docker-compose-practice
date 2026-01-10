package com.MT.laos.service;

import com.MT.laos.DAO.Provider;
import com.MT.laos.repository.UserRepository;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.Date;
import java.util.Optional;

@Service
@Slf4j
@Getter
public class JwtService { // JWT 생성 (AT, RT) , 정보 조회 판단 로직

    // @Value : 일반적으로 외부화된 속성을 주입하는데 사용 / application.yml에서 jwt 프로퍼티 주입
    // 토큰 생성 검증 과정에서 보안 및 관리상 설정 파일에서 관리해서 주입해서 사용하는 방식이 안전
    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.access.expiration}")
    private Long accessExpiration;

    @Value("${jwt.refresh.expiration}")
    private Long refreshExpiration;

    @Value("${jwt.access.header}")
    private String accessHeader;

    @Value("${jwt.refresh.header}")
    private String refreshHeader;

    /**
     * JWT 토큰 생성과 검증을 다룰 때 자주 사용하는 상수 값 사용
     * Subject : 데이터의 주제 또는 주체를 의미 (흔히 토큰이 어떤 사용자 어떤 대상을 위한 것인지 식별 용도)
     * Claim : 토큰에 담기는 실제 정보(속성, 데이터) 이름(Key), 값(Value)쌍으로 이뤄져 있음
     * 클레임 이름으로 이메일 값을 받음 (JWT 페이로드에 이메일 주소 정보 포함)
     * 헤더 Authorization 키에 Bearer 값이 들어가게됨
     */

    private static final String ACCESS_TOKEN_Subject = "AccessToken";
    private static final String REFRESH_TOKEN_Subject = "RefreshToken";
    private static final String EMAIL_CLAIM = "email";
    private static final String USER_NUM_CLAIM = "userNum";
    private static final String PROVIDER_CLAIM = "provider";
    // 표준 Authorization 헤더 접두사 (공백 포함)
    private static final String BEARER = "Bearer ";

    private final UserRepository userRepository;

    public JwtService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    // AccessToken 생성 로직

    public String createAccessToken(String email, String provider) {
        Date now = new Date(); // 토큰 생성 시간은 현재 시간으로 설정

        return JWT.create() // 토큰 생성 시작
                .withSubject(ACCESS_TOKEN_Subject) // 토큰 주제 설정
                .withExpiresAt(new Date(now.getTime() + accessExpiration)) // 토큰 만료 기간
                .withClaim(EMAIL_CLAIM, email) // 사용자 이메일을 클레임으로 추가
                .withClaim(PROVIDER_CLAIM, provider) // 소셜 로그인 타입을 클레임으로 추가 ex) 구글 , 페이스북
                .sign(Algorithm.HMAC512(secret)); // HMAC512 알고리즘과 비밀 키를 사용하여 토큰 서명
    }

    // userId 기반 토큰 생성 (권장: 내부 식별자)
    public String createAccessTokenByUserNum(Integer userNum) {
        Date now = new Date();
        return JWT.create()
                .withSubject(ACCESS_TOKEN_Subject)
                .withExpiresAt(new Date(now.getTime() + accessExpiration))
                .withClaim(USER_NUM_CLAIM, userNum)
                .sign(Algorithm.HMAC512(secret));
    }

    // RefreshToken 생성 로직
    public String createRefreshToken() {
        Date now = new Date();
        return JWT.create()
                .withSubject(REFRESH_TOKEN_Subject) //토큰 주제 설정
                .withExpiresAt(new Date(now.getTime() + refreshExpiration)) // 토큰 만료 기간
                .sign(Algorithm.HMAC512(secret)); // HMAC512 알고리즘과 비밀 키를 사용하여 토큰 서명
    }

    // AT 헤더에 담아서 전달하는 로직 (클라이언트가 최초 로그인해서 AT를 발급받을 때)
    public void sendAccessToken(HttpServletResponse response, String accessToken) {
        response.setStatus(HttpServletResponse.SC_OK); // HTTP 200 설정
        response.addHeader(accessHeader, BEARER + accessToken); // 응답 헤더에 AT 정보 보냄 (Bearer 접두사 포함)
        log.info("AccessToken을 재발급합니다 {}", accessToken); // log를 통해 재발급된 AT 정보 출력
    }

    // AT, RT 헤더에 담아서 전달하는 로직 (클라이언트가 로그인 했거나, RT로 AT 갱신할 때)
    public void sendRefreshToken(HttpServletResponse response,String accessToken, String refreshToken) {
        response.setStatus(HttpServletResponse.SC_OK);

        response.addHeader(accessHeader, BEARER + accessToken); // 응답 헤더에 AT 정보 보냄 (Bearer 접두사 포함)
        response.addHeader(refreshHeader, BEARER + refreshToken); // 응답 헤더에 RT 정보 보냄 (Bearer 접두사 포함)

        log.info("Header에 AccessToken과 RefreshToken 보낼 준비가 완료됐습니다.");
    }

    /**
     * ✅ HTTP 요청 헤더에서 AccessToken 추출하는 메서드
     *
     * 이 메서드는 "Authorization" 헤더(또는 yml 에서 정의한 accessHeader)에 들어있는 값을
     * 안전하게 파싱해서 **순수 JWT 문자열만** 꺼내주는 역할을 한다.
     *
     * 예상되는 헤더 형식:
     *   Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb
     *
     * 왜 Optional 을 쓰는가?
     *   - 헤더가 아예 없거나(null) 비어 있을 수 있기 때문
     *   - 형식이 잘못된 경우에도 NPE 를 던지는 대신 "토큰 없음" 으로 처리하기 위함
     */
    public Optional<String> extractAccessToken(HttpServletRequest request) {
        // 1) accessHeader 이름(기본: Authorization)으로 헤더 값을 읽어온다.
        String headerValue = request.getHeader(accessHeader);
        if (headerValue == null || headerValue.isEmpty()) {
            // 헤더 자체가 없으면 "토큰 없음" 으로 간주
            return Optional.empty();
        }
        
        // 2) 앞뒤 공백 제거 후, "Bearer " 접두사를 제거한다.
        String token = headerValue.trim();
        if (token.startsWith(BEARER)) {
            // "Bearer " 로 정확히 시작하는 정상적인 경우
            token = token.substring(BEARER.length()).trim();
        } else if (token.toLowerCase().startsWith("bearer ")) {
            // 혹시 "bearer " 처럼 소문자로 들어오는 경우도 방어적으로 처리
            token = token.substring(7).trim();
        }
        
        // 3) 콤마가 있으면 첫 번째 토큰만 사용
        //    - 일부 환경에서 "token1, refreshToken = token2" 처럼 이상한 값이 들어올 수 있어
        //      이런 경우 AccessToken(첫 번째 값)만 안전하게 사용하기 위한 방어 로직
        if (token.contains(",")) {
            token = token.split(",")[0].trim();
        }
        
        // 4) JWT 토큰 형식 검사: 반드시 header.payload.signature 의 3부분으로 구성되어야 함
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            log.warn("잘못된 JWT 토큰 형식: {}개의 부분으로 구성됨 (예상: 3개), 토큰: {}", parts.length, token.length() > 50 ? token.substring(0, 50) + "..." : token);
            // 구조가 이상하면 더 이상 진행하지 않고 "토큰 없음" 으로 처리
            return Optional.empty();
        }
        
        // 5) 여기까지 통과했다면, 형식적으로는 정상적인 JWT 이므로 그대로 반환
        return Optional.of(token);
    }

    /**
     * ✅ HTTP 요청 헤더에서 RefreshToken 추출하는 메서드
     *
     * 기본 규칙:
     *  - 클라이언트는 **Authorization 헤더에 "Bearer <RefreshToken>" 형식으로** RT 를 담아서 보낸다.
     *  - 예) Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
     *
     * 호환성:
     *  - 과거에 사용하던 "Authorization-refresh" 헤더도 함께 지원한다.
     *    (둘 중 하나만 있어도 OK, 우선순위는 refreshHeader → accessHeader)
     */
    public Optional<String> extractRefreshToken(HttpServletRequest request) {
        // 1) 우선 yml 에 설정된 refreshHeader (기본: "Authorization-refresh") 를 시도
        String headerValue = request.getHeader(refreshHeader);

        // 2) 만약 위 헤더가 없다면, "Authorization" 헤더에서도 한 번 더 시도
        if (headerValue == null || headerValue.isEmpty()) {
            headerValue = request.getHeader(accessHeader);
        }

        // 3) 둘 다 없다면 RefreshToken 이 없는 것으로 판단
        if (headerValue == null || headerValue.isEmpty()) {
            return Optional.empty();
        }

        // 4) "Bearer " 접두사로 시작하는지 확인하고, 접두사를 제거한 실제 토큰만 추출
        String token = headerValue.trim();
        if (token.startsWith(BEARER)) {
            token = token.substring(BEARER.length()).trim();
        } else if (token.toLowerCase().startsWith("bearer ")) {
            token = token.substring(7).trim();
        } else {
            // 전혀 다른 형식이면 RefreshToken 으로 인정하지 않음
            log.warn("잘못된 RefreshToken 헤더 형식입니다: {}", token.length() > 50 ? token.substring(0, 50) + "..." : token);
            return Optional.empty();
        }

        return Optional.of(token);
    }

    // 액세스 토큰에서 claim으로 정의해둔 이메일 추출
    public Optional<String> extractEmail(String accessToken) {
        try {
            // try-catch문 활용해서 추출값이 있으면 builder 통해 반환, 없으면 Optional.Empty() 반환
            var claim = JWT.require(Algorithm.HMAC512(secret)) // JWT 시크릿키로 토큰 유효성 검사
                    .build() // 빌더 반환해서 verifier 생성
                    .verify(accessToken) // 액세스 토큰이 유효한지 검증하고 일치하지 않으면 catch 구문으로 넘어가 오류 발생
                    .getClaim(EMAIL_CLAIM);
            
            if (claim.isNull()) {
                return Optional.empty();
            }
            
            return Optional.ofNullable(claim.asString());
        } catch (Exception e) {
            log.error("유효하지 않은 액세스 토큰입니다. email 추출 실패: {}", e.getMessage());
            return Optional.empty();
        }
    }

    // userId 추출 (로컬 로그인용)
    public Optional<Integer> extractUserNum(String accessToken) {
        try {
            var claim = JWT.require(Algorithm.HMAC512(secret))
                    .build()
                    .verify(accessToken)
                    .getClaim(USER_NUM_CLAIM);
            
            if (claim.isNull()) {
                return Optional.empty();
            }
            
            Integer userNum = claim.asInt(); // createAccessTokenByUserNum 에서 Integer 로 넣었으므로 asInt 로 꺼낸다.
            return Optional.ofNullable(userNum);
        } catch (Exception e) {
            log.error("유효하지 않은 액세스 토큰입니다. userNum 추출 실패: {}", e.getMessage());
            return Optional.empty();
        }
    }

    // 액세스 토큰 검증하고 소셜 타입 추출
    public Optional<Provider> extractProvider(String accessToken) {
        try { // ENUM 같이 자바 객체 타입은 JWT 구조인 JSON에 바로 저장할 수 없으므로 스트링으로 지정한 후 토큰에서 문자열 추출
            var claim = JWT.require(Algorithm.HMAC512(secret))
                    .build()
                    .verify(accessToken)
                    .getClaim(PROVIDER_CLAIM);
            
            if (claim.isNull()) {
                return Optional.empty();
            }
            
            String SocialTypeStr = claim.asString();
            if (SocialTypeStr == null || SocialTypeStr.isEmpty()) {
                return Optional.empty();
            }

            // 문자열을 ENUM으로 변환후 Optional로 감싸서 반환
            return Optional.of(Provider.valueOf(SocialTypeStr));
        } catch (Exception e) {
            log.error("유효하지 않은 액세스 토큰입니다. provider 추출 실패: {}", e.getMessage());
            return Optional.empty();
        }
    }

    // 리프레시 토큰 DB에 저장(업데이트) 로직
    public void updateRefreshToken(String email, Provider provider, String refreshToken) {

        userRepository.findByEmailAndProvider(email, provider.name())
                .ifPresentOrElse(user -> { // Optional 처리시 사용
                            user.updateRefreshToken(refreshToken); // 사용자일 경우 리프레시 토큰 업데이트
                            userRepository.save(user); // 업데이트 된 리프레시 토큰 DB에 다시 업데이트해서 저장
                        }, () -> log.error("사용자 이메일과 소셜 타입이 존재하지 않습니다.") // 사용자 없을 경우 오류 출력
                );
    }

    // 로컬/소셜 공통: userId로 RT 업데이트
    public void updateRefreshTokenByUserNum(Integer userNum, String refreshToken) {
        userRepository.findById(userNum).ifPresent(user -> {
            user.updateRefreshToken(refreshToken);
            userRepository.save(user);
        });
    }

    // 토큰 유효성 검증하는 메서드
    public boolean isTokenValid(String Token) { // 예외처리
        try {
            JWT.require(Algorithm.HMAC512(secret)).build().verify(Token);
            return true;
        } catch (Exception e) {
            log.error("유효하지 않은 토큰입니다. {}", e.getMessage()); // 객체 오류 메시지 문자열로 반환하는 메서드
            return false;
        }
    }

    // 로그아웃: RefreshToken 삭제 (로컬 로그인용)
    public void deleteRefreshTokenByUserNum(Integer userNum) {
        userRepository.findByUserNum(userNum).ifPresent(user -> {
            user.updateRefreshToken(null); // RefreshToken을 null로 설정하여 무효화
            userRepository.save(user);
            log.info("사용자 번호 {}의 RefreshToken이 삭제되었습니다.", userNum);
        });
    }

    // 로그아웃: RefreshToken 삭제 (소셜 로그인용)
    public void deleteRefreshToken(String email, Provider provider) {
        userRepository.findByEmailAndProvider(email, provider.name()).ifPresent(user -> {
            user.updateRefreshToken(null); // RefreshToken을 null로 설정하여 무효화
            userRepository.save(user);
            log.info("이메일 {} (provider: {})의 RefreshToken이 삭제되었습니다.", email, provider);
        });
    }
}