package br.com.forensic.scanner;

import br.com.forensic.model.Finding;
import br.com.forensic.model.Severity;
import br.com.forensic.service.HashService;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

public class FileScanner {

    private final HashService hashService = new HashService();

    private static final List<String> SUSPICIOUS_EXTENSIONS = List.of(
            ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi"
    );

    private static final List<String> SUSPICIOUS_NAMES = List.of(
            "keylog",
            "logger",
            "hook",
            "stealer",
            "clipper",
            "rat",
            "spy",
            "capture",
            "keyboard",
            "password",
            "token",
            "miner",
            "payload",
            "inject",
            "grabber"
    );

    public List<Finding> scanDefaultWindowsPaths() {
        List<Finding> findings = new ArrayList<>();

        for (Path path : getDefaultWindowsPaths()) {
            if (Files.exists(path)) {
                findings.addAll(scan(path));
            }
        }

        return findings;
    }

    public List<Finding> scan(Path root) {
        List<Finding> findings = new ArrayList<>();
        Instant thirtyDaysAgo = Instant.now().minus(30, ChronoUnit.DAYS);

        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    try {
                        String fileName = file.getFileName().toString().toLowerCase();

                        boolean suspiciousExtension = SUSPICIOUS_EXTENSIONS.stream()
                                .anyMatch(fileName::endsWith);

                        boolean suspiciousName = SUSPICIOUS_NAMES.stream()
                                .anyMatch(fileName::contains);

                        boolean recentlyCreated = attrs.creationTime()
                                .toInstant()
                                .isAfter(thirtyDaysAgo);

                        boolean suspiciousLocation = isSuspiciousLocation(file);

                        if (suspiciousExtension && (suspiciousName || recentlyCreated || suspiciousLocation)) {
                            Finding finding = new Finding();

                            finding.setTitle("Arquivo potencialmente suspeito");
                            finding.setFilePath(file.toString());
                            finding.setSizeBytes(attrs.size());
                            finding.setCreatedAt(attrs.creationTime().toInstant());
                            finding.setModifiedAt(attrs.lastModifiedTime().toInstant());
                            finding.setSha256(hashService.sha256(file));

                            int score = 0;

                            if (suspiciousExtension) {
                                score += 10;
                                finding.addReason("Extensão executável ou script: " + getExtension(fileName));
                            }

                            if (suspiciousName) {
                                score += 30;
                                finding.addReason("Nome contém termo suspeito");
                            }

                            if (recentlyCreated) {
                                score += 15;
                                finding.addReason("Arquivo criado nos últimos 30 dias");
                            }

                            if (suspiciousLocation) {
                                score += 25;
                                finding.addReason("Arquivo localizado em diretório comumente abusado");
                            }

                            finding.setSeverity(resolveSeverity(score));
                            findings.add(finding);
                        }

                    } catch (Exception ignored) {
                    }

                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });

        } catch (IOException ignored) {
        }

        return findings;
    }

    private List<Path> getDefaultWindowsPaths() {
        List<Path> paths = new ArrayList<>();

        String userHome = System.getProperty("user.home");
        String appData = System.getenv("APPDATA");
        String localAppData = System.getenv("LOCALAPPDATA");
        String programData = System.getenv("ProgramData");

        if (appData != null) {
            paths.add(Paths.get(appData));
        }

        if (localAppData != null) {
            paths.add(Paths.get(localAppData));
        }

        if (programData != null) {
            paths.add(Paths.get(programData));
        }

        paths.add(Paths.get(userHome, "Downloads"));
        paths.add(Paths.get(userHome, "Desktop"));
        paths.add(Paths.get(userHome, "Documents"));
        paths.add(Paths.get(userHome, "AppData", "Local", "Temp"));
        paths.add(Paths.get(userHome, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        paths.add(Paths.get("C:\\Windows\\Temp"));

        return paths;
    }

    private boolean isSuspiciousLocation(Path file) {
        String path = file.toString().toLowerCase();

        return path.contains("\\appdata\\roaming")
                || path.contains("\\appdata\\local\\temp")
                || path.contains("\\windows\\temp")
                || path.contains("\\programdata");
    }

    private Severity resolveSeverity(int score) {
        if (score >= 70) {
            return Severity.CRITICAL;
        }

        if (score >= 50) {
            return Severity.HIGH;
        }

        if (score >= 25) {
            return Severity.MEDIUM;
        }

        return Severity.LOW;
    }

    private String getExtension(String fileName) {
        int index = fileName.lastIndexOf(".");
        return index >= 0 ? fileName.substring(index) : "";
    }
}