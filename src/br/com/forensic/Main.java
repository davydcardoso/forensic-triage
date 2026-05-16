package br.com.forensic;

import br.com.forensic.model.Finding;
import br.com.forensic.report.ReportWriter;
import br.com.forensic.scanner.FileScanner;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;

public class Main {

    public static void main(String[] args) throws Exception {
        System.out.println("====================================");
        System.out.println(" Forensic Triage Scanner");
        System.out.println("====================================");
        System.out.println("Iniciando análise...");

        FileScanner fileScanner = new FileScanner();
        List<Finding> findings = fileScanner.scanDefaultWindowsPaths();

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