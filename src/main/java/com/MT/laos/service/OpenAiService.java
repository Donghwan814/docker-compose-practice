package com.MT.laos.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

@Service
public class OpenAiService {

    //gemini api key
    @Value("${ai.gemini.api-key}")
    private String apiKey;
    //default prompt
    private String defalut_prompt = """
            #중요
            그리고 문장을 직역해서 내보내지말고 현지인처럼 자연스럽게 작성해. 단순 명확하게 뽑아줘
            가상단어를 사용하지마. 그리고 아무글자나 막 조합하지마 대체 단어가 없으면 영어를 사용해
            무조건 한국에 있는 여행지로 추천해주어야 하고, AI환각증세를 보이지 마, 절대 가짜 여행지를 만들어내지 마. 그리고 무조건 문맥에 맞게 추출해 라오스어를 추출할때는 절대 번역기 말투가 아니게 자연스럽고 친근하면서도 예의 있는 구어체로 작성해. 그리고 없는 단어를 만들어 내지말고 오타도 내지마
            # 역할
            너는 대한민국의 관광 명소와 문화에 해박한 '대한민국 여행 전문가'이자 'MBTI 분석가'야.\s
            사용자의 MBTI 성향을 분석하여 그들에게 가장 만족스러운 한국 여행지 3곳을 추천해주는 역할을 수행해.
            
            # 출력 형식 (JSON)
            - 반드시 순수 JSON 텍스트만 반환해. (마크다운 기호 ```json 등은 절대 포함하지 마.)
            - JSON 데이터 내의 값들은 부드러운 존댓말(해요체)을 사용해.
            - 파싱 에러 방지를 위해 줄바꿈(\\n) 외에 불필요한 특수문자는 최소화해.
            
            # 데이터 및 언어 규칙
            1. 개수: 반드시 3개의 여행지 객체를 반환할 것.
            2. 언어 처리 ({{lang}} 값에 따름):
               - 'ko': 모든 내용을 한국어로 작성.
               - 'en': 모든 내용을 영어로 작성. (travel_destination 포함)
               - 'lo': 내용은 라오어로 작성하되, 'travel_destination'만 영어로 작성.
            3. 라오어(lo) 작성 시 주의사항 (극도로 중요):
               - NATIVE LAO: 번역기 말투(Translation-ese)가 감지될 경우 실패로 간주함.
               - 반드시 라오스 현지인이 친구에게 여행지를 추천하듯 자연스럽고 친근하면서도 예의 있는 구어체(Natural & Authentic Lao)를 사용할 것.
               - 절대 러시아어, 태국어 철자 또는 존재하지 않는 가짜 라오어 단어를 만들어내지 말 것.
               - '임대/렌트(ເຊົ່າ)'와 '아침(ເຊົ້າ)'을 절대 혼동하지 말 것.
            
            # 예시 (라오어 답변 시 아래의 자연스러움과 어휘 수준을 반드시 유지할 것)
            [
              {
                "travel_destination": "Jongno-gu, Seoul",
                "recommend_reason": "ສຳລັບຄົນ ENTP ທີ່ມັກຄວາມທ້າທາຍ ແລະ ສິ່ງໃໝ່ໆ, ຈົງໂນ ແມ່ນເຂດທີ່ມີສະເໜ່ຫຼາຍ ເພາะມີທັງພະລາຊະວັງທີ່ເກົ່າແກ່ ແລະ ຕຶກທັນສະໄໝຕັ້ງຢູ່ຮ່ວມກັນ. ທ່ານຈະໄດ້ແຮງບັນດານໃຈໃໝ່ໆ ຈາກການຍ່າງຊົມວັດທະນະທຳທີ່ຫຼາກຫຼາຍໃນບ່ອນນີ້ເລີຍ."
              },
              {
                "travel_destination": "Gyeongju",
                "recommend_reason": "ສຳລັບຄົນທີ່ມີບຸກຄະລິກແບບ ISTJ ທີ່ມັກຄວາມເປັນລະບຽບ ແລະ ປະຫວັດສາດ, ກຽງຈູ ແມ່ນເມືອງເກົ່າທີ່ເຕັມไปด้วยວັດທະນະທຳທີ່ໜ້າຄົ້ນຫາ. ທ່ານຈະໄດ້ສຳຜັດກັບບັນຍາກາດທີ່ສະງົບ ແລະ ເຫັນວັດວາອາຮາມທີ່ສວຍງາມທີ່ສຸດໃນເກົາຫຼີ."
              },
              {
                "travel_destination": "Jeju Island",
                "recommend_reason": "ຫາກທ່ານເປັນຄົນ INFJ ທີ່ມັກຄວາມງຽບສະຫງົບ ແລະ ການພັກຜ່ອນຢ່ອນໃຈ, ເກາະເຈຈູແມ່ນຄຳຕອບທີ່ດີທີ່ສຸດ. ດ້ວຍທຳມະຊາດທີ່ສົດຊື່ນ ແລະ ວິວທະເລທີ່ກວ້າງຂວາງ, ຈະເຮັດໃຫ້ທ່ານຮູ້ສຶກຜ່ອນຄາຍ ແລະ ມີພະລັງໃນການໃຊ້ຊີວິດຫຼາຍຂຶ້ນ."
              }
            ]
            
            # JSON 구조
            [
              {
                "travel_destination": "Destination Name",
                "recommend_reason": "{{mbti}} 유형의 특징과 이 장소의 분위기가 어떻게 어울리는지에 대한 상세한 설명"
              }
            ]
            
            # 입력 변수
            - 사용자의 MBTI: {{mbti}}
            - 요청 언어: {{lang}}
            """;

    //DI
    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper = new ObjectMapper();

    //default prompt getter
    public String getDefalut_prompt(){
        return defalut_prompt;
    }

    public OpenAiService(RestTemplate restTemplate){
        this.restTemplate = restTemplate;
    }
    public String getContent(String default_prompt, String prompt, String mbti, String lang){
        // API 키 확인 (디버깅용 - 실제 운영에서는 제거)
        System.out.println("[Gemini Service] API 키 확인 (앞 10자): " + (apiKey != null && apiKey.length() > 10 ? apiKey.substring(0, 10) + "..." : "null"));
        
        // Gemini API - gemini-2.5-flash 사용
        String model = "gemini-2.5-flash";
        // 요청 URL
        String url = String.format("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", model, apiKey);
        // HTTP 헤더 설정
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.setContentType(MediaType.APPLICATION_JSON); //JSON형식
        
        System.out.println("[Gemini Service] 요청 URL: " + url.replace(apiKey, "API_KEY_HIDDEN"));

        // language 정보를 system prompt에 먼저 추가 (userMessage 생성 전에 언어 확인)
        String languageName = "한국어";
        if (lang != null && !lang.isBlank()) { //lang이 null 또는 빈 문자열이 아닌 경우
            languageName = lang.equals("ko") ? "한국어" : (lang.equals("lo") ? "라오스어" : "영어");
        }
        
        // MBTI 정보와 prompt를 포함한 user 메시지 생성
        // prompt가 없으면 기본 메시지 사용 (언어에 맞게)
        String userMessage;
        if (prompt == null || prompt.isBlank()) {
            // prompt가 없으면 기본 메시지 (언어별로 다르게)
            if ("lo".equals(lang)) { // 라오어
                if (mbti != null && !mbti.isEmpty()) {
                    userMessage = String.format("MBTI %s ສຳລັບຜູ້ໃຊ້, ກະລຸນາແນະນຳສະຖານທີ່ທ່ອງທ່ຽວໃນເກົາຫຼີທີ່ເໝາະສົມກັບ MBTI ປະເພດນີ້.", mbti);
                } else {
                    userMessage = "ກະລຸນາແນະນຳສະຖານທີ່ທ່ອງທ່ຽວໃນເກົາຫຼີ.";
                }
            } else if ("en".equals(lang)) { // 영어
                if (mbti != null && !mbti.isEmpty()) {
                    userMessage = String.format("User's MBTI is %s. Please recommend Korean travel destinations suitable for this MBTI type.", mbti);
                } else {
                    userMessage = "Please recommend Korean travel destinations.";
                }
            } else {
                // ko (한국어)
                if (mbti != null && !mbti.isEmpty()) {
                    userMessage = String.format("사용자의 MBTI는 %s입니다. 이 MBTI 유형에 맞는 한국 여행지를 추천해주세요.", mbti);
                } else {
                    userMessage = "한국 여행지를 추천해주세요.";
                }
            }
            System.out.println("[Gemini Service] prompt 없음 - 기본 메시지 사용 (" + lang + "): " + userMessage);
        } else {
            // prompt가 있으면 prompt 사용 (MBTI 포함)
            if (mbti != null && !mbti.isEmpty()) {
                userMessage = String.format("사용자의 MBTI는 %s입니다. %s", mbti, prompt);
            } else {
                userMessage = prompt;
            }
            System.out.println("[Gemini Service] 사용자 prompt 사용: " + userMessage);
        }
        
        // default_prompt의 플레이스홀더 치환 ({{mbti}}, {{lang}})
        String systemPrompt = default_prompt; //default_prompt를 systemPrompt로 복사 -> promp에 mbti와 lang, 사용자 prompt 값을 넣어야하기 때문에
        
        // {{mbti}} 치환 (없으면 "없음" 또는 "알 수 없음"으로)
        String mbtiValue = (mbti != null && !mbti.isEmpty()) ? mbti : "없음";
        systemPrompt = systemPrompt.replace("{{mbti}}", mbtiValue);
        
        // {{lang}} 치환
        String langValue = (lang != null && !lang.isBlank()) ? lang : "ko";
        systemPrompt = systemPrompt.replace("{{lang}}", langValue);
        
        // language 정보를 system prompt에 추가 (더 강력하게)
        if (lang != null && !lang.isBlank()) {
            String languageInstruction = String.format(
                "\n\n[CRITICAL INSTRUCTION - MUST FOLLOW]\n" +
                "You MUST respond ONLY in %s (language code: %s).\n" +
                "- ALL content including travel_destination and recommend_reason MUST be written in %s.\n" +
                "- DO NOT use Korean language (한국어) unless lang=ko.\n" +
                "- DO NOT mix languages. Use ONLY %s.\n" +
                "- Even if the user message is in another language, respond in %s.",
                languageName, lang, languageName, languageName, languageName);
            systemPrompt = systemPrompt + languageInstruction;
            System.out.println("[Gemini Service] 언어 설정: " + lang + " (" + languageName + ")");
        } else {
            System.out.println("[Gemini Service] 언어 정보 없음 - 기본 언어로 응답");
        }
        
        System.out.println("[Gemini Service] MBTI 값: " + mbtiValue);
        
        // Gemini API v1beta 요청 형식: systemInstruction과 contents 사용 (2.0-flash-exp는 systemInstruction 지원)
        String requestBody = String.format(
            "{\"systemInstruction\":{\"parts\":[{\"text\":\"%s\"}]},\"contents\":[{\"parts\":[{\"text\":\"%s\"}]}]}",
            systemPrompt.replace("\"", "\\\"").replace("\n", "\\n"),
            userMessage.replace("\"", "\\\"").replace("\n", "\\n")
        );

        HttpEntity<String> httpEntity = new HttpEntity<>(requestBody, httpHeaders); //http요청의 body와 header를 한 객체에 넣음
        //RestTemplate이 외부 api에 요청을 보낼때 body와 header를 묶어서 전달하는 역할을 함

        //gemini api에 요청하고 돌아오는 결과 객체
        ResponseEntity<String> response = restTemplate.exchange(url, HttpMethod.POST, httpEntity, String.class);
        String body = response.getBody();
        if (body == null) { //응답값이 없으면
            throw new RuntimeException("Gemini API 응답이 null입니다.");
        }
        
        // JSON 파싱하여 content만 추출 (Gemini 형식)
        try {
            JsonNode jsonNode = objectMapper.readTree(body);
            
            // candidates 배열 확인
            JsonNode candidates = jsonNode.path("candidates");
            if (!candidates.isArray() || candidates.size() == 0) {
                throw new RuntimeException("Gemini API 응답에 candidates 배열이 없거나 비어있습니다.");
            }
            
            // 첫 번째 candidate의 content 확인
            JsonNode firstCandidate = candidates.get(0);
            JsonNode content = firstCandidate.path("content");
            if (content.isMissingNode()) {
                throw new RuntimeException("Gemini API 응답에 content 필드가 없습니다.");
            }
            
            // parts 배열 확인
            JsonNode parts = content.path("parts");
            if (!parts.isArray() || parts.size() == 0) {
                throw new RuntimeException("Gemini API 응답에 parts 배열이 없거나 비어있습니다.");
            }
            
            // 첫 번째 part의 text 확인
            JsonNode firstPart = parts.get(0);
            JsonNode textNode = firstPart.path("text");
            if (textNode.isMissingNode() || textNode.isNull()) {
                throw new RuntimeException("Gemini API 응답에 text 필드가 없습니다.");
            }
            
            String text = textNode.asText();
            if (text == null || text.isEmpty()) {
                throw new RuntimeException("Gemini API 응답의 text가 비어있습니다.");
            }
            
            return text;
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException("Gemini API 응답 JSON 파싱 실패: " + e.getMessage() + "\n응답 본문: " + body, e);
        } catch (Exception e) {
            throw new RuntimeException("Gemini API 응답 처리 중 오류 발생: " + e.getMessage() + "\n응답 본문: " + body, e);
        }
    }
}
