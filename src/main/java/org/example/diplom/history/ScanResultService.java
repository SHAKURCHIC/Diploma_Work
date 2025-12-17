package org.example.diplom.history;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.example.diplom.ai.dto.SecResponseDto;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class ScanResultService {

    private final ScanResultRepository repo;
    private final ObjectMapper om;

    public ScanResult saveScan(String url, SecResponseDto dto) {
        if (dto == null) {
            dto = new SecResponseDto();
        }

        int high = safeInt(dto.getHighCount());
        int med  = safeInt(dto.getMediumCount());
        int low  = safeInt(dto.getLowCount());

        if ((high + med + low) == 0 && dto.getIssues() != null) {
            for (SecResponseDto.Issue i : dto.getIssues()) {
                if (i == null || i.getSeverity() == null) continue;
                String sev = i.getSeverity().toUpperCase();
                switch (sev) {
                    case "HIGH"   -> high++;
                    case "MEDIUM" -> med++;
                    case "LOW"    -> low++;
                }
            }
        }

        Integer score = dto.getScore();
        String grade = dto.getGrade();

        if (score == null) {
            score = roughScore(high, med, low);
        }

        String risk = decideRiskLevel(high, med, low, score);

        String json = "{}";
        try {
            json = om.writeValueAsString(dto);
        } catch (Exception ignored) {}

        ScanResult entity = new ScanResult();
        entity.setUrl(url);
        entity.setScannedAt(LocalDateTime.now());
        entity.setSummary(dto.getSummary());
        entity.setRiskLevel(risk);
        entity.setHighCount(high);
        entity.setMediumCount(med);
        entity.setLowCount(low);
        entity.setScore(score);
        entity.setGrade((grade == null || grade.isBlank()) ? null : grade.trim());
        entity.setRawJson(json);

        return repo.save(entity);
    }

    public List<ScanResult> latest(int limit) {
        return repo.findTop20ByOrderByScannedAtDesc();
    }

    public List<ScanResult> search(String q) {
        if (q == null || q.isBlank()) return latest(20);
        return repo.findByUrlContainingIgnoreCaseOrderByScannedAtDesc(q.trim());
    }

    public Optional<ScanResult> findOne(Long id) {
        return repo.findById(id);
    }

    private int safeInt(Integer v) {
        return v == null ? 0 : v;
    }

    private int roughScore(int high, int med, int low) {
        int penalty = high * 20 + med * 10 + low * 3;
        int score = 100 - penalty;
        if (score < 0) score = 0;
        if (score > 100) score = 100;
        return score;
    }

    private String decideRiskLevel(int high, int med, int low, Integer score) {
        int total = high + med + low;
        int s = (score == null) ? 0 : score;

        if (high > 0) {
            return "HIGH";
        }
        if (s < 40 && total > 0) {
            return "HIGH";
        }
        if (med > 0) {
            return "MEDIUM";
        }
        if (s < 70 && total > 0) {
            return "MEDIUM";
        }
        if (low > 0) {
            return "LOW";
        }
        return "NONE";
    }
}
