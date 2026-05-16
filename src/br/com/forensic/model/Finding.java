package br.com.forensic.model;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class Finding {

    private Severity severity;
    private String title;
    private String filePath;
    private String sha256;
    private long sizeBytes;
    private Instant createdAt;
    private Instant modifiedAt;
    private List<String> reasons = new ArrayList<>();

    public Finding() {
    }

    public Severity getSeverity() {
        return severity;
    }

    public void setSeverity(Severity severity) {
        this.severity = severity;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getFilePath() {
        return filePath;
    }

    public void setFilePath(String filePath) {
        this.filePath = filePath;
    }

    public String getSha256() {
        return sha256;
    }

    public void setSha256(String sha256) {
        this.sha256 = sha256;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public void setSizeBytes(long sizeBytes) {
        this.sizeBytes = sizeBytes;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getModifiedAt() {
        return modifiedAt;
    }

    public void setModifiedAt(Instant modifiedAt) {
        this.modifiedAt = modifiedAt;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public void addReason(String reason) {
        this.reasons.add(reason);
    }
}