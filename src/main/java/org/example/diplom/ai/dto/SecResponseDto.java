package org.example.diplom.ai.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;

import java.util.*;

@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class SecResponseDto {

    private String summary;

    // Raw issues from AI / heuristics
    private List<Issue> issues = new ArrayList<>();

    // ---------- Analytics fields ----------

    // Totals
    private int totalIssues;
    private int highCount;
    private int mediumCount;
    private int lowCount;

    // Overall score 0–100 and letter grade
    private int score;       // 0..100
    private String grade;    // A / B / C / D / F

    // Issues distribution by location: HEAD/BODY/SCRIPTS/STYLES/URL
    private Map<String, Integer> byLocation = new LinkedHashMap<>();

    // Distinct OWASP categories detected
    private Set<String> owaspCategories = new LinkedHashSet<>();

    // Average severity (1=LOW, 2=MEDIUM, 3=HIGH)
    private double avgSeverity;

    // Share of high issues in all issues (0..1)
    private double highRatio;

    // Share of script-related issues (SCRIPTS + inline JS)
    private double scriptRiskRatio;

    @Data
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Issue {
        private String severity;
        private String location;
        private String description;
        private String recommendation;

        @JsonProperty("owasp_top10")
        private String owasp_top10;

        private String codeExample;
        private String fixedExample;
    }
}
