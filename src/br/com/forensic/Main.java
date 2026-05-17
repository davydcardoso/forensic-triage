package br.com.forensic;

import br.com.forensic.model.Finding;
import br.com.forensic.report.ReportWriter;
import br.com.forensic.scanner.FileScanner;
import br.com.forensic.scanner.ProcessScanner;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class Main {

    public static void main(String[] args) throws Exception {
        System.out.println("====================================");
        System.out.println(" Forensic Triage Scanner");
        System.out.println("====================================");

        List<Finding> findings = new ArrayList<>();

        System.out.println("Analisando arquivos...");
        FileScanner fileScanner = new FileScanner();
        findings.addAll(fileScanner.scanDefaultWindowsPaths());

        System.out.println("Analisando processos em execução...");
        ProcessScanner processScanner = new ProcessScanner();
        findings.addAll(processScanner.scanRunningProcesses());

        Path outputDir = Path.of("output");
        ReportWriter reportWriter = new ReportWriter();

        reportWriter.writeJson(outputDir.resolve("findings.json"), findings);
        reportWriter.writeHtml(outputDir.resolve("report.html"), findings);

        System.out.println("Análise concluída.");
        System.out.println("Data/Hora: " + LocalDateTime.now());
        System.out.println("Achados: " + findings.size());
        System.out.println("Relatórios gerados:");
        System.out.println("- output/findings.json");
        System.out.println("- output/report.html");
    }
}
