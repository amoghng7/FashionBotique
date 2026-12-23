package aviatorlab.harness.doubles;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Safe process-execution recorder (FND-006).
 * Records executable and argument-array boundaries and returns configured output.
 * NEVER spawns a real OS process.
 */
public final class ProcessRecorder {
    private final List<Invocation> invocations = Collections.synchronizedList(new ArrayList<>());
    private int defaultExitCode = 0;
    private String defaultStdout = "";
    private String defaultStderr = "";

    public ProcessRecorder configureResponse(int exitCode, String stdout, String stderr) {
        this.defaultExitCode = exitCode;
        this.defaultStdout = stdout == null ? "" : stdout;
        this.defaultStderr = stderr == null ? "" : stderr;
        return this;
    }

    public Result execute(String executable, String... args) {
        List<String> argList = args == null ? Collections.emptyList() : Collections.unmodifiableList(Arrays.asList(args));
        invocations.add(new Invocation(executable, argList));
        return new Result(defaultExitCode, defaultStdout, defaultStderr);
    }

    public List<Invocation> recorded() {
        synchronized (invocations) {
            return new ArrayList<>(invocations);
        }
    }

    public void clear() {
        invocations.clear();
    }

    public static final class Invocation {
        private final String executable;
        private final List<String> args;

        public Invocation(String executable, List<String> args) {
            this.executable = executable;
            this.args = args;
        }

        public String getExecutable() { return executable; }
        public List<String> getArgs() { return args; }
    }

    public static final class Result {
        private final int exitCode;
        private final String stdout;
        private final String stderr;

        public Result(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }

        public int getExitCode() { return exitCode; }
        public String getStdout() { return stdout; }
        public String getStderr() { return stderr; }
    }
}
