package br.com.forensic.scanner;

import br.com.forensic.model.Finding;
import br.com.forensic.model.ProcessInfo;
import br.com.forensic.model.Severity;
import br.com.forensic.service.PowerShellRunner;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class ProcessScanner {

    private final PowerShellRunner powerShellRunner = new PowerShellRunner();

    public List<Finding> scanRunningProcesses() {
        List<Finding> findings = new ArrayList<>();
        List<ProcessInfo> processes = getProcesses();

        for (ProcessInfo process : processes) {
            int score = 0;

            Finding finding = new Finding();
            finding.setTitle("Processo em execução potencialmente suspeito");
            finding.setFilePath(process.getExecutablePath());

            String name = safeLower(process.getName());
            String path = safeLower(process.getExecutablePath());
            String commandLine = safeLower(process.getCommandLine());

            if (path.isBlank()) {
                score += 20;
                finding.addReason("Processo sem caminho de executável disponível");
            }

            if (isSuspiciousLocation(path)) {
                score += 35;
                finding.addReason("Processo executando a partir de diretório comumente abusado");
            }

            if (isSystemImpersonation(name, path)) {
                score += 45;
                finding.addReason("Processo aparenta imitar processo legítimo do Windows fora do diretório esperado");
            }

            if (hasSuspiciousCommandLine(commandLine)) {
                score += 35;
                finding.addReason("Linha de comando contém padrão suspeito");
            }

            if (hasSuspiciousName(name)) {
                score += 30;
                finding.addReason("Nome do processo contém termo suspeito");
            }

            if (score >= 35) {
                finding.setSeverity(resolveSeverity(score));
                finding.addReason("PID: " + process.getPid());
                finding.addReason("Nome: " + process.getName());
                finding.addReason("Comando: " + process.getCommandLine());
                findings.add(finding);
            }
        }

        return findings;
    }

    private List<ProcessInfo> getProcesses() {
        List<ProcessInfo> processes = new ArrayList<>();

        String command = """
                Get-CimInstance Win32_Process |
                Select-Object ProcessId, Name, ExecutablePath, CommandLine |
                ForEach-Object {
                    "$($_.ProcessId)|$($_.Name)|$($_.ExecutablePath)|$($_.CommandLine)"
                }
                """;

        List<String> lines = powerShellRunner.run(command);

        for (String line : lines) {
            if (line == null || line.isBlank() || line.startsWith("ERROR|")) {
                continue;
            }

            String[] parts = line.split("\\|", 4);

            String pid = parts.length > 0 ? parts[0] : "";
            String name = parts.length > 1 ? parts[1] : "";
            String path = parts.length > 2 ? parts[2] : "";
            String commandLine = parts.length > 3 ? parts[3] : "";

            processes.add(new ProcessInfo(pid, name, path, commandLine));
        }

        return processes;
    }

    private boolean isSuspiciousLocation(String path) {
        return path.contains("\\appdata\\roaming")
                || path.contains("\\appdata\\local\\temp")
                || path.contains("\\windows\\temp")
                || path.contains("\\programdata")
                || path.contains("\\users\\public")
                || path.contains("\\temp\\");
    }

    private boolean hasSuspiciousName(String name) {
        return name.contains("keylog")
                || name.contains("logger")
                || name.contains("stealer")
                || name.contains("clipper")
                || name.contains("rat")
                || name.contains("spy")
                || name.contains("grabber")
                || name.contains("hook")
                || name.contains("capture")
                || name.contains("keyboard")
                || name.contains("token")
                || name.contains("miner");
    }

    private boolean hasSuspiciousCommandLine(String commandLine) {
        return commandLine.contains("-enc")
                || commandLine.contains("encodedcommand")
                || commandLine.contains("bypass")
                || commandLine.contains("hidden")
                || commandLine.contains("downloadstring")
                || commandLine.contains("invoke-expression")
                || commandLine.contains("iex")
                || commandLine.contains("frombase64string")
                || commandLine.contains("webclient")
                || commandLine.contains("appdata")
                || commandLine.contains("temp");
    }

    private boolean isSystemImpersonation(String name, String path) {
        boolean systemLikeName = name.equals("svchost.exe")
                || name.equals("lsass.exe")
                || name.equals("csrss.exe")
                || name.equals("winlogon.exe")
                || name.equals("services.exe")
                || name.equals("explorer.exe")
                || name.equals("rundll32.exe")
                || name.equals("regsvr32.exe")
                || name.equals("spoolsv.exe");

        if (!systemLikeName) {
            return false;
        }

        return !(path.contains("\\windows\\system32\\")
                || path.contains("\\windows\\syswow64\\")
                || path.equals("c:\\windows\\explorer.exe"));
    }

    private Severity resolveSeverity(int score) {
        if (score >= 90) {
            return Severity.CRITICAL;
        }

        if (score >= 65) {
            return Severity.HIGH;
        }

        return Severity.MEDIUM;
    }

    private String safeLower(String value) {
        return value == null ? "" : value.toLowerCase();
    }
}
