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

    private static final int MIN_SCORE_TO_REPORT = 25;

    private static final List<String> EXECUTABLE_EXTENSIONS = List.of(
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
                        if (!Files.isRegularFile(file)) {
                            return FileVisitResult.CONTINUE;
                        }

                        String fileName = file.getFileName().toString().toLowerCase();

                        boolean executable = hasExecutableExtension(fileName);
                        boolean suspiciousLocation = isSuspiciousLocation(file);
                        boolean userDownloadLocation = isUserDownloadLocation(file);
                        boolean suspiciousName = hasSuspiciousName(fileName);
                        boolean doubleExtension = hasDoubleExtension(fileName);
                        boolean systemImpersonation = isSystemImpersonation(file);
                        boolean recentlyCreated = attrs.creationTime()
                                .toInstant()
                                .isAfter(thirtyDaysAgo);

                        int score = 0;

                        Finding finding = new Finding();
                        finding.setTitle("Arquivo potencialmente suspeito");
                        finding.setFilePath(file.toString());
                        finding.setSizeBytes(attrs.size());
                        finding.setCreatedAt(attrs.creationTime().toInstant());
                        finding.setModifiedAt(attrs.lastModifiedTime().toInstant());

                        if (executable && suspiciousLocation) {
                            score += 25;
                            finding.addReason("Executável/script localizado em diretório comumente abusado");
                        }

                        if (executable && userDownloadLocation) {
                            score += 5;
                            finding.addReason("Executável/script em pasta de usuário; baixo peso isoladamente");
                        }

                        if (suspiciousName) {
                            score += 30;
                            finding.addReason("Nome contém termo suspeito");
                        }

                        if (doubleExtension) {
                            score += 35;
                            finding.addReason("Arquivo possui extensão dupla potencialmente enganosa");
                        }

                        if (systemImpersonation) {
                            score += 40;
                            finding.addReason("Nome semelhante a processo legítimo do Windows fora do diretório esperado");
                        }

                        if (recentlyCreated && !userDownloadLocation) {
                            score += 10;
                            finding.addReason("Arquivo criado recentemente fora de pasta comum de download/documentos");
                        }

                        if (score >= MIN_SCORE_TO_REPORT) {
                            finding.setSeverity(resolveSeverity(score));
                            finding.setSha256(hashService.sha256(file));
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

    private boolean hasExecutableExtension(String fileName) {
        return EXECUTABLE_EXTENSIONS.stream()
                .anyMatch(fileName::endsWith);
    }

    private boolean hasSuspiciousName(String fileName) {
        return SUSPICIOUS_NAMES.stream()
                .anyMatch(fileName::contains);
    }

    private boolean isSuspiciousLocation(Path file) {
        String path = file.toString().toLowerCase();

        return path.contains("\\appdata\\roaming")
                || path.contains("\\appdata\\local\\temp")
                || path.contains("\\windows\\temp")
                || path.contains("\\programdata")
                || path.contains("/appdata/roaming")
                || path.contains("/appdata/local/temp")
                || path.contains("/windows/temp")
                || path.contains("/programdata");
    }

    private boolean isUserDownloadLocation(Path file) {
        String path = file.toString().toLowerCase();

        return path.contains("/downloads/")
                || path.contains("\\downloads\\")
                || path.contains("/desktop/")
                || path.contains("\\desktop\\")
                || path.contains("/documents/")
                || path.contains("\\documents\\");
    }

    private boolean hasDoubleExtension(String fileName) {
        return fileName.matches(".*\\.(pdf|doc|docx|xls|xlsx|jpg|png|jpeg|txt|csv)\\.(exe|scr|bat|cmd|ps1|vbs|js|jar)$");
    }

    private boolean isSystemImpersonation(Path file) {
        String fileName = file.getFileName().toString().toLowerCase();
        String path = file.toString().toLowerCase();

        boolean systemLikeName = fileName.equals("svchost.exe")
                || fileName.equals("lsass.exe")
                || fileName.equals("csrss.exe")
                || fileName.equals("winlogon.exe")
                || fileName.equals("services.exe")
                || fileName.equals("explorer.exe")
                || fileName.equals("rundll32.exe")
                || fileName.equals("regsvr32.exe")
                || fileName.equals("spoolsv.exe");

        if (!systemLikeName) {
            return false;
        }

        return !(path.contains("\\windows\\system32\\")
                || path.contains("\\windows\\syswow64\\"));
    }

    private Severity resolveSeverity(int score) {
        if (score >= 90) {
            return Severity.CRITICAL;
        }

        if (score >= 65) {
            return Severity.HIGH;
        }

        if (score >= 35) {
            return Severity.MEDIUM;
        }

        return Severity.LOW;
    }
}
