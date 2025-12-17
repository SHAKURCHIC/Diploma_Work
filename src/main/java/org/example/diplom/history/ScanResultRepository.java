package org.example.diplom.history;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ScanResultRepository extends JpaRepository<ScanResult, Long> {


    List<ScanResult> findTop20ByOrderByScannedAtDesc();


    List<ScanResult> findByUrlContainingIgnoreCaseOrderByScannedAtDesc(String urlPart);
}
