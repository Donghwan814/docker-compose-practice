package com.MT.laos.controller;

import com.MT.laos.DAO.User;
import com.MT.laos.DTO.OpenAiRequestDTO;
import com.MT.laos.DTO.OpenAiResponseDTO;
import com.MT.laos.repository.UserRepository;
import com.MT.laos.service.JwtService;
import com.MT.laos.service.OpenAiService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Optional;

@RestController
@Slf4j
public class OpenAiController {
    private final OpenAiService openAiService;
    private final JwtService jwtService;
    private final UserRepository userRepository;
    
    public OpenAiController(OpenAiService openAiService, JwtService jwtService, UserRepository userRepository){
        this.openAiService = openAiService;
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }
    
    @PostMapping("/question")
    public ResponseEntity<?> getChatCpmpletions(HttpServletRequest request, @RequestBody OpenAiRequestDTO requestDTO){
        log.info("[OpenAI] POST /question 요청 도착");
        log.info("[OpenAI] Authorization 헤더: {}", request.getHeader("Authorization"));
        
        // 요청 DTO 유효성 검사
        if (requestDTO == null) {
            log.warn("[OpenAI] 요청 DTO가 null입니다.");
            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body("요청 데이터가 필요합니다.");
        }
        
        // lang은 필수값
        String lang = requestDTO.getLang(); // ko, lo, en 중 하나를 가져옴
        if (lang == null || lang.isBlank()) { // lang이 비어있으면 오류
            log.warn("[OpenAI] lang이 비어있습니다.");
            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body("lang은 필수값입니다. (ko, lo, en 중 하나)");
        }
        
        // prompt는 선택사항 (없으면 null)
        String prompt = requestDTO.getPrompt(); // 사용자가 입력한 추가 프롬프트를 가져옴
        log.info("[OpenAI] 받은 lang 값: {}", lang);
        log.info("[OpenAI] 받은 prompt 값: {}", prompt != null ? prompt : "(없음 - 기본 프롬프트 사용)");
        
        // AccessToken 추출
        Optional<String> accessTokenOptional = jwtService.extractAccessToken(request);
        if (accessTokenOptional.isEmpty()) { // 토큰이 없으면 오류
            log.warn("[OpenAI] AccessToken 없음 - 헤더 이름: {}", jwtService.getAccessHeader());
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 필요합니다.");
        }
        
        String accessToken = accessTokenOptional.get();
        log.info("[OpenAI] 추출된 토큰 길이: {}", accessToken.length());
        log.info("[OpenAI] 추출된 토큰 (앞 30자): {}", accessToken.length() > 30 ? accessToken.substring(0, 30) + "..." : accessToken);
        log.info("[OpenAI] 토큰 부분 개수: {}", accessToken.split("\\.").length);
        
        // 토큰 유효성 검사
        if (!jwtService.isTokenValid(accessToken)) {
            log.warn("[OpenAI] 토큰 유효성 검사 실패");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("AccessToken이 만료되었거나 유효하지 않습니다.");
        }
        log.info("[OpenAI] 토큰 유효성 검사 통과");
        
        // 사용자 찾기 (로컬 → 소셜 순서로 시도)
        User user = null;
        
        // 로컬 로그인: userNum으로 찾기
        Optional<Integer> userNumClaim = jwtService.extractUserNum(accessToken); //토큰에서 userNum 추출
        if (userNumClaim.isPresent()) { //userNum이 있으면
            Integer userNum = userNumClaim.get();
            log.info("[OpenAI] userNum으로 사용자 조회 시도: {}", userNum);
            user = userRepository.findByUserNum(userNum).orElse(null);
            if (user != null) {
                log.info("[OpenAI] userNum으로 사용자 찾음: {}", user.getUserNum());
            }
        } else {
            log.info("[OpenAI] userNum 클레임 없음");
        }
        
        // 소셜 로그인: email + provider로 찾기
        if (user == null) {
            Optional<String> emailClaim = jwtService.extractEmail(accessToken); //토큰에서 email 추출
            Optional<com.MT.laos.DAO.Provider> providerClaim = jwtService.extractProvider(accessToken); //토큰에서 provider 추출
            log.info("[OpenAI] email 클레임: {}, provider 클레임: {}", 
                    emailClaim.isPresent() ? emailClaim.get() : "없음",
                    providerClaim.isPresent() ? providerClaim.get() : "없음");
            
            if (emailClaim.isPresent() && providerClaim.isPresent()) { //email과 provider가 있으면
                String email = emailClaim.get();
                String provider = providerClaim.get().name();
                log.info("[OpenAI] email + provider로 사용자 조회 시도: {}, {}", email, provider);
                user = userRepository.findByEmailAndProvider(email, provider).orElse(null);
                if (user != null) {
                    log.info("[OpenAI] email + provider로 사용자 찾음: {}", user.getUserNum());
                }
            }
        }
        
        if (user == null) { //사용자를 못 찾으면 오류
            log.warn("[OpenAI] 사용자를 찾을 수 없습니다.");
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("사용자를 찾을 수 없습니다.");
        }
        
        try {
            log.info("[OpenAI] Gemini API 호출 시작 - 사용자: {}", user.getUserNum());
            // 사용자의 MBTI 정보 가져오기 (항상 넘김, 없으면 null)
            String mbtiType = null;
            if (user.getMbti() != null) { // MBTI 정보가 있으면
                mbtiType = user.getMbti().getMbtiType();
                log.info("[OpenAI] 사용자 MBTI 타입: {}", mbtiType);
            } else {
                log.info("[OpenAI] 사용자 MBTI 정보 없음 (null로 전달)");
            }
            // prompt가 없으면 null로 전달 (Service에서 기본 메시지 사용)
            String content = openAiService.getContent(openAiService.getDefalut_prompt(), prompt, mbtiType, lang);
            log.info("[OpenAI] OpenAI API 호출 성공");
            OpenAiResponseDTO response = new OpenAiResponseDTO(content);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("[OpenAI] 오류 발생: {}", e.getMessage(), e);
            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("OpenAI API 호출 중 오류가 발생했습니다: " + e.getMessage());
        }
    }
}
