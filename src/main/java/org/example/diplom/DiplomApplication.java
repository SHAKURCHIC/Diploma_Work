package org.example.diplom;

import org.example.diplom.ai.AiService;
import org.example.diplom.ai.dto.SecRequestDto;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class DiplomApplication {

    public static void main(String[] args) {
        SpringApplication.run(DiplomApplication.class, args);
    }

    @Bean
    ApplicationRunner warmup(AiService ai) {
        return args -> {
            try {
                SecRequestDto req = new SecRequestDto();
                req.setUrl("warmup://local");
                req.setHead("");
                req.setBody("");
                req.setStyles("");
                req.setScripts("");
                req.setActiveBlock("HEAD");
                ai.secAnalyze(req);
            } catch (Exception ignored) {}
        };
    }
}
