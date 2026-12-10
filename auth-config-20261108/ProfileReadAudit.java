import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.file.*;
import java.util.*;

/** Query only the existing import anchors, preserving the analyzed database. */
public class ProfileReadAudit {
    private static Program program;
    private static final Set<Function> callers = new LinkedHashSet<>();
    private static String csv(Object value) {
        return "\"" + String.valueOf(value).replace("\"", "\"\"") + "\"";
    }
    private static String offset(Address address) {
        var source = program.getMemory().getAddressSourceInfo(address);
        return source == null || source.getFileOffset() < 0 ? "" : Long.toString(source.getFileOffset());
    }
    private static void references(Address address, String label, PrintWriter output) {
        for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
            Address from = reference.getFromAddress();
            Function function = program.getFunctionManager().getFunctionContaining(from);
            Instruction instruction = program.getListing().getInstructionAt(from);
            output.println(csv(label) + "," + csv(address) + "," + csv(offset(address)) + "," +
                csv(from) + "," + csv(offset(from)) + "," + csv(reference.getReferenceType()) + "," +
                csv(function == null ? "" : function.getEntryPoint()) + "," + csv(instruction == null ? "" : instruction));
            if (function != null && instruction != null) callers.add(function);
        }
    }
    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), new HeadlessGhidraApplicationConfiguration());
        GhidraProject project = GhidraProject.openProject(args[1], "Alpha-Launcher-Analysis", true);
        program = project.openProgram("/", "Alpha2026.10.7.exe", true);
        Path output = Path.of(args[2]);
        try {
            if (!"7b88206693abba5092666f0b20bd8d3ab5305cbbd36e4fd4945a08f19b1e25e9".equals(program.getExecutableSHA256())) {
                throw new IOException("Unexpected sample digest");
            }
            try (PrintWriter refs = new PrintWriter(Files.newBufferedWriter(output.resolve("profile-api-xrefs.csv")));
                 PrintWriter status = new PrintWriter(Files.newBufferedWriter(output.resolve("profile-api-status.txt")))) {
                refs.println("anchor,target,target_file_offset,from,from_file_offset,type,caller,instruction");
                status.println("Evidence-ID AUTH8-GHIDRA-PROFILE");
                status.println("SHA256 " + program.getExecutableSHA256());
                status.println("Saved instructions " + program.getListing().getNumInstructions());
                for (String value : List.of("14365c928", "1431b9020")) {
                    Address address = program.getAddressFactory().getAddress(value);
                    int length = value.equals("1431b9020") ? 8 : 24;
                    for (int index = 0; index < length; index++) references(address.add(index), "profile-anchor", refs);
                }
                for (Symbol symbol : program.getSymbolTable().getSymbols("GetPrivateProfileStringA")) {
                    status.println("Symbol " + symbol.getAddress() + " " + symbol.getName(true));
                    references(symbol.getAddress(), "GetPrivateProfileStringA symbol", refs);
                }
                status.println("Instruction-backed caller functions " + callers.size());
                DecompInterface decompiler = new DecompInterface();
                try {
                    decompiler.openProgram(program);
                    for (Function function : callers) {
                        var result = decompiler.decompileFunction(function, 20, TaskMonitor.DUMMY);
                        status.println("Decompile " + function.getEntryPoint() + " " + result.decompileCompleted() + " " + result.getErrorMessage());
                        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                            String header = "/* Ghidra pseudocode; sample " + program.getExecutableSHA256() + "; VA " + function.getEntryPoint() + "; offset " + offset(function.getEntryPoint()) + " */\n";
                            Files.writeString(output.resolve("profile-caller-" + function.getEntryPoint() + ".c"), header + result.getDecompiledFunction().getC());
                        }
                    }
                } finally { decompiler.dispose(); }
            }
            System.out.println("PROFILE_AUDIT_COMPLETE callers=" + callers.size());
        } finally {
            project.close(program);
            project.close();
        }
    }
}
