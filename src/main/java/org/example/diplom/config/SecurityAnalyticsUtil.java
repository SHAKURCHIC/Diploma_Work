package org.example.diplom.config;

import org.example.diplom.ai.dto.SecResponseDto;

import java.util.*;

public class SecurityAnalyticsUtil {

    public static void enrich(SecResponseDto dto) {
        if (dto == null || dto.getIssues() == null || dto.getIssues().isEmpty()) {
            dto.setTotalIssues(0);
            dto.setHighCount(0);
            dto.setMediumCount(0);
            dto.setLowCount(0);
            dto.setScore(100);
            dto.setGrade("A");
            dto.setByLocation(Collections.emptyMap());
            dto.setOwaspCategories(Collections.emptySet());
            dto.setAvgSeverity(0.0);
            dto.setHighRatio(0.0);
            dto.setScriptRiskRatio(0.0);
            return;
        }

        var issues = dto.getIssues();

        int high = 0;
        int medium = 0;
        int low = 0;

        Map<String, Integer> byLocation = new LinkedHashMap<>();
        Set<String> owasp = new LinkedHashSet<>();

        int penalty = 0;
        int severitySum = 0;

        int scriptRelated = 0;

        for (SecResponseDto.Issue issue : issues) {
            String sev = safeUpper(issue.getSeverity(), "LOW");
            String loc = safeUpper(issue.getLocation(), "BODY");

            byLocation.merge(loc, 1, Integer::sum);

            String ow = safe(issue.getOwasp_top10());
            if (!ow.isEmpty()) {
                owasp.add(ow);
            }

            switch (sev) {
                case "HIGH" -> {
                    high++;
                    penalty += 15;
                    severitySum += 3;
                }
                case "MEDIUM" -> {
                    medium++;
                    penalty += 7;
                    severitySum += 2;
                }
                default -> {
                    low++;
                    penalty += 3;
                    severitySum += 1;
                }
            }

            if ("SCRIPTS".equals(loc)) {
                scriptRelated++;
            }
        }

        int total = issues.size();

        int baseScore = 100;
        int score = Math.max(0, baseScore - penalty);
        String grade = toGrade(score);

        double avgSeverity = total > 0 ? (double) severitySum / total : 0.0;
        double highRatio = total > 0 ? (double) high / total : 0.0;
        double scriptRiskRatio = total > 0 ? (double) scriptRelated / total : 0.0;

        dto.setTotalIssues(total);
        dto.setHighCount(high);
        dto.setMediumCount(medium);
        dto.setLowCount(low);
        dto.setScore(score);
        dto.setGrade(grade);
        dto.setByLocation(byLocation);
        dto.setOwaspCategories(owasp);
        dto.setAvgSeverity(avgSeverity);
        dto.setHighRatio(highRatio);
        dto.setScriptRiskRatio(scriptRiskRatio);
    }

    private static String safe(String s) {
        return s == null ? "" : s.trim();
    }

    private static String safeUpper(String s, String def) {
        String v = safe(s);
        return v.isEmpty() ? def : v.toUpperCase(Locale.ROOT);
    }

    private static String toGrade(int score) {
        if (score >= 90) return "A";
        if (score >= 75) return "B";
        if (score >= 60) return "C";
        if (score >= 40) return "D";
        return "F";
    }
}
