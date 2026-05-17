package br.com.forensic.model;

public class ProcessInfo {

    private String pid;
    private String name;
    private String executablePath;
    private String commandLine;

    public ProcessInfo(String pid, String name, String executablePath, String commandLine) {
        this.pid = pid;
        this.name = name;
        this.executablePath = executablePath;
        this.commandLine = commandLine;
    }

    public String getPid() {
        return pid;
    }

    public String getName() {
        return name;
    }

    public String getExecutablePath() {
        return executablePath;
    }

    public String getCommandLine() {
        return commandLine;
    }
}
