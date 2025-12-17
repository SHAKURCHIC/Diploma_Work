package org.example.diplom.history;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Entity
@Table(name = "scan_result")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class ScanResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 2048)
    private String url;

    @Column(nullable = false)
    private LocalDateTime scannedAt;

    @Column(length = 4000)
    private String summary;

    @Column(nullable = false, length = 16)
    private String riskLevel;

    private int highCount;
    private int mediumCount;
    private int lowCount;

    /** 0–100 */
    private Integer score;

    /**  A/B/C/D/F */
    @Column(length = 8)
    private String grade;


    @Column(name = "raw_json", columnDefinition = "TEXT")
    private String rawJson;
}
