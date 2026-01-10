package com.MT.laos.socialLogin.userinfo;

import com.MT.laos.DAO.Provider;
import com.MT.laos.DAO.User;
import com.MT.laos.repository.UserRepository;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

import java.util.Collections;
import java.util.Map;

@Slf4j
@Getter
@Service
@RequiredArgsConstructor
public class CustomOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    // 소셜 로그인 사용자 정보를 DB 와 연동하기 위한 Repository
    private final UserRepository userRepository;

    /**
     * Spring Security 의 OAuth2 로그인 흐름에서
     * "소셜 제공자(Google)에게서 사용자 정보를 실제로 가져오는" 핵심 메서드.
     *
     * 호출 시점:
     *   - 사용자가 브라우저에서 /oauth2/authorization/google 로 리다이렉트
     *   - Google 로그인/동의 완료 후, Spring Security 가 자동으로 토큰 + 사용자 정보를 요청
     *   - 그때 이 loadUser 메서드가 호출된다.
     *
     * 주요 단계:
     *   1) DefaultOAuth2UserService 를 사용해서 Google 로부터 원본 사용자 정보(JSON)를 받아온다.
     *   2) registrationId 를 통해 어떤 소셜 제공자인지 판별한다(현재는 google 만 지원).
     *   3) OAuthDTO 로 변환하여, provider 별 공통 형태로 정리한다.
     *   4) 이메일 + provider 기준으로 우리 DB 에 사용자가 있는지 조회하고, 없으면 새로 저장한다.
     *   5) 최종적으로는 우리 서비스에서 쓰기 편한 CustomOAuth2User 로 래핑하여 반환한다.
     */
    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        log.info("[OAuth] 소셜 로그인 요청 시작");

        // 1. Spring 기본 OAuth2UserService 를 사용해서 실제 HTTP 통신 + 사용자 정보 조회 수행
        OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate = new DefaultOAuth2UserService();
        OAuth2User oAuth2User = delegate.loadUser(userRequest);

        // 2. 소셜 타입 판별 (현재는 Google만 지원)
        String registrationId = userRequest.getClientRegistration().getRegistrationId();
        Provider provider = toProvider(registrationId);

        // 3. OAuth provider 식별자 key (예: Google - sub, Facebook - id)
        String nameAttributeKey = userRequest.getClientRegistration()
                .getProviderDetails()
                .getUserInfoEndpoint()
                .getUserNameAttributeName();

        // 4. provider 가 내려준 사용자 정보 원본(JSON) 전체
        Map<String, Object> attributes = oAuth2User.getAttributes();

        // 5. provider 별로 공통 포맷의 DTO(OAuthDTO) 로 변환
        OAuthDTO extractDTO = OAuthDTO.of(provider, nameAttributeKey, attributes);

        // 6. 우리 서비스 DB에 사용자 정보 저장 OR 기존 사용자 조회
        User user = getOrSaveUser(extractDTO, provider);

        // 7. Spring Security 컨텍스트에 넣을 CustomOAuth2User 객체 생성 후 반환
        //    - 이후 OAuth2LoginSuccessHandler 에서 이 객체를 꺼내 JWT 발급에 사용한다.
        return new CustomOAuth2User(
                Collections.singleton(new SimpleGrantedAuthority("ROLE_USER")),
                attributes,
                nameAttributeKey,
                user.getEmail(),
                user.getNickname(),
                user.getProvider()
        );
    }

    private Provider toProvider(String registrationId) {
        // Facebook 등 다른 소셜 로그인을 더 이상 지원하지 않으므로
        // registrationId가 google이 아니면 예외를 발생시킨다.
        if (!"google".equalsIgnoreCase(registrationId)) {
            throw new IllegalArgumentException("지원하지 않는 소셜 로그인입니다: " + registrationId);
        }
        return Provider.GOOGLE;
    }

    private User getOrSaveUser(OAuthDTO oAuthDTO, Provider provider) {
        String email = oAuthDTO.getOAuth2UserInfo().getEmail();
        return userRepository.findByEmailAndProvider(email, provider.name())
                .orElseGet(() -> saveUser(oAuthDTO, provider));
    }

    private User saveUser(OAuthDTO oAuthDTO, Provider provider) {
        User createUser = oAuthDTO.toEntity(provider, oAuthDTO.getOAuth2UserInfo());
        log.info("신규 소셜 유저 저장: {}", createUser);
        return userRepository.save(createUser);
    }
}


