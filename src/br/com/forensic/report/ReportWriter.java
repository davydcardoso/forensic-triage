package br.com.forensic.report;

import br.com.forensic.model.Finding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class ReportWriter {

    public void writeJson(Path output, List<Finding> findings) throws IOException {
        StringBuilder json = new StringBuilder();

        json.append("[\n");

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);

            json.append("  {\n");
            json.append("    \"severity\": \"").append(escape(f.getSeverity().name())).append("\",\n");
            json.append("    \"title\": \"").append(escape(f.getTitle())).append("\",\n");
            json.append("    \"filePath\": \"").append(escape(f.getFilePath())).append("\",\n");
            json.append("    \"sha256\": \"").append(escape(f.getSha256())).append("\",\n");
            json.append("    \"sizeBytes\": ").append(f.getSizeBytes()).append(",\n");
            json.append("    \"createdAt\": \"").append(f.getCreatedAt()).append("\",\n");
            json.append("    \"modifiedAt\": \"").append(f.getModifiedAt()).append("\",\n");
            json.append("    \"reasons\": [");

            for (int r = 0; r < f.getReasons().size(); r++) {
                json.append("\"").append(escape(f.getReasons().get(r))).append("\"");

                if (r < f.getReasons().size() - 1) {
                    json.append(", ");
                }
            }

            json.append("]\n");
            json.append("  }");

            if (i < findings.size() - 1) {
                json.append(",");
            }

            json.append("\n");
        }

        json.append("]\n");

        Files.createDirectories(output.getParent());
        Files.writeString(output, json.toString());
    }

    public void writeHtml(Path output, List<Finding> findings) throws IOException {
        StringBuilder html = new StringBuilder();

        html.append("""
                <!DOCTYPE html>
                <html lang="pt-BR">
                <head>
                    <meta charset="UTF-8">
                    <title>Relatório de Triagem Forense</title>
                    <style>
                        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
                        h1 { color: #222; }
                        .finding { background: white; padding: 20px; margin-bottom: 16px; border-radius: 8px; }
                        .LOW { border-left: 6px solid #4caf50; }
                        .MEDIUM { border-left: 6px solid #ff9800; }
                        .HIGH { border-left: 6px solid #f44336; }
                        .CRITICAL { border-left: 6px solid #8b0000; }
                        code { background: #eee; padding: 2px 4px; border-radius: 4px; }
                    </style>
                </head>
                <body>
                <h1>Relatório de Triagem Forense</h1>
                """);

        html.append("<p>Total de achados: ").append(findings.size()).append("</p>");

        for (Finding f : findings) {
            html.append("<div class=\"finding ").append(f.getSeverity()).append("\">");
            html.append("<h2>").append(escape(f.getSeverity().name())).append(" - ").append(escape(f.getTitle())).append("</h2>");
            html.append("<p><strong>Arquivo:</strong> <code>").append(escape(f.getFilePath())).append("</code></p>");
            html.append("<p><strong>SHA-256:</strong> <code>").append(escape(f.getSha256())).append("</code></p>");
            html.append("<p><strong>Tamanho:</strong> ").append(f.getSizeBytes()).append(" bytes</p>");
            html.append("<p><strong>Criado em:</strong> ").append(f.getCreatedAt()).append("</p>");
            html.append("<p><strong>Modificado em:</strong> ").append(f.getModifiedAt()).append("</p>");

            html.append("<p><strong>Motivos:</strong></p>");
            html.append("<ul>");

            for (String reason : f.getReasons()) {
                html.append("<li>").append(escape(reason)).append("</li>");
            }

            html.append("</ul>");
            html.append("</div>");
        }

        html.append("""
                </body>
                </html>
                """);

        Files.createDirectories(output.getParent());
        Files.writeString(output, html.toString());
    }

    private String escape(String value) {
        if (value == null) {
            return "";
        }

        return value
                .replace("&", "&amp;")
                .replace("\"", "\\\"")
                .replace("<", "&lt;")
                .replace(">", "&gt;");
    }
}