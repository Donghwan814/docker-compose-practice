package com.MT.laos.DTO;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * OpenAI API 요청 DTO
 * - prompt: 사용자가 입력한 질문/프롬프트
 * - lang: 응답 언어 (ko, lo, en)
 */
@Getter
@Setter
@NoArgsConstructor
public class OpenAiRequestDTO {
    
    private String prompt;
    
    private String lang; // ko, lo, en
}
