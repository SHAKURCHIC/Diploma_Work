package org.example.diplom.controller;

import lombok.RequiredArgsConstructor;
import org.example.diplom.ai.AiService;
import org.example.diplom.ai.dto.SecRequestDto;
import org.example.diplom.ai.dto.SecResponseDto;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
@RequestMapping("/api")
public class AnalyzeController {

    private final AiService aiService;

    @PostMapping(
            value = "/analyze",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<SecResponseDto> analyze(@RequestBody SecRequestDto req) {
        try {
            SecResponseDto result = aiService.analyze(req);
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            SecResponseDto err = new SecResponseDto();
            err.setSummary("Ошибка при анализе: " + e.getMessage());
            return ResponseEntity.internalServerError().body(err);
        }
    }
}
