package org.example.diplom.ai.dto;

import lombok.Data;

@Data
public class SecIssueDto {
    private String severity;       // HIGH | MEDIUM | LOW
    private String location;       // HEAD | BODY | SCRIPTS | STYLES | URL
    private String description;
    private String recommendation;
    private String owasp_top10;
}
