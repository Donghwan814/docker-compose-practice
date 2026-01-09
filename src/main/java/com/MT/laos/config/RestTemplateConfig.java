package com.MT.laos.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestTemplate;

@Configuration
public class RestTemplateConfig { //다른 서버의 api를 호출하기 위해 필요한 탬플릿, OpenAi를 호출하기때문에 필요함
    @Bean
    public RestTemplate restTemplate(){
        return new RestTemplate();
    }
}
