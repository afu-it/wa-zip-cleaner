// The console that runs PowerShell inside the lab. Under Wine the stock pwsh console exits at once without output, so this
// one hosts the same engine: coloured text goes to stdout, typed answers come from stdin, and the exit code is kept.
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Management.Automation.Runspaces;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

public static class Program {
  public static int Main(string[] args) {
    var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
    try { return Run(args, output); }
    catch (Exception e) { output.WriteLine("LAB HOST ERROR " + e); return 70; }
  }

  static string Quote(string s) => "'" + s.Replace("'", "''") + "'";

  static int Run(string[] args, StreamWriter output) {
    string script = null;
    for (int i = 0; i < args.Length && script == null; i++) {
      switch (args[i].TrimStart('-', '/').ToLowerInvariant()) {
        case "executionpolicy": case "ep": case "windowstyle": i++; break;
        case "encodedcommand": case "enc": case "e": script = Encoding.Unicode.GetString(Convert.FromBase64String(args[i + 1])); break;
        case "command": case "c": script = string.Join(" ", args, i + 1, args.Length - i - 1); break;
        case "file":
          var call = new StringBuilder("& " + Quote(args[i + 1]));
          for (int k = i + 2; k < args.Length; k++) call.Append(' ').Append(args[k].StartsWith("-") ? args[k] : Quote(args[k]));
          script = call + "; if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }";
          break;
      }
    }
    var host = new LabHost(output);
    var state = InitialSessionState.CreateDefault();
    state.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
    state.ThreadOptions = PSThreadOptions.UseCurrentThread;
    using (var space = RunspaceFactory.CreateRunspace(host, state)) {
      space.Open();
      using (var shell = PowerShell.Create()) {
        shell.Runspace = space;
        shell.AddScript("Import-Module WinStandIns -DisableNameChecking -Global").Invoke();
        shell.Commands.Clear();
        shell.AddScript(script).AddCommand("Out-Default");
        shell.Commands.Commands[0].MergeMyResults(PipelineResultTypes.Error, PipelineResultTypes.Output);
        try { shell.Invoke(); }
        catch (RuntimeException e) {
          output.WriteLine(e.ErrorRecord + "\n" + e.ErrorRecord.InvocationInfo?.PositionMessage);
          return host.ExitCode ?? 1;
        }
      }
      return host.ExitCode ?? 0;
    }
  }
}

// Wine's Win32_Process leaves CommandLine empty for other processes, so it is read from the process itself.
public static class LabProcess {
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr at, byte[] into, IntPtr size, out IntPtr read);
  [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int what, IntPtr[] info, int size, out int read);

  static byte[] Read(IntPtr h, long at, int size) {
    var b = new byte[size];
    return ReadProcessMemory(h, (IntPtr)at, b, (IntPtr)size, out _) ? b : null;
  }

  public static string CommandLine(int pid) {
    var h = OpenProcess(0x0410, false, pid);
    if (h == IntPtr.Zero) return "";
    try {
      var info = new IntPtr[6];
      if (NtQueryInformationProcess(h, 0, info, 48, out _) != 0) return "";
      var peb = Read(h, (long)info[1] + 0x20, 8);
      if (peb == null) return "";
      var text = Read(h, BitConverter.ToInt64(peb) + 0x70, 16);
      if (text == null) return "";
      var chars = Read(h, BitConverter.ToInt64(text, 8), BitConverter.ToUInt16(text, 0));
      return chars == null ? "" : Encoding.Unicode.GetString(chars);
    } finally { CloseHandle(h); }
  }
}

public class LabHost : PSHost {
  readonly LabUI ui;
  public int? ExitCode;
  public LabHost(StreamWriter output) { ui = new LabUI(output); }
  public override string Name => "ConsoleHost";
  public override Version Version => new Version(5, 1);
  public override Guid InstanceId { get; } = Guid.NewGuid();
  public override PSHostUserInterface UI => ui;
  public override CultureInfo CurrentCulture => CultureInfo.GetCultureInfo("en-US");
  public override CultureInfo CurrentUICulture => CultureInfo.GetCultureInfo("en-US");
  public override void SetShouldExit(int code) { ExitCode = code; }
  public override void EnterNestedPrompt() { }
  public override void ExitNestedPrompt() { }
  public override void NotifyBeginApplication() { }
  public override void NotifyEndApplication() { }
}

public class LabScreen : PSHostRawUserInterface {
  public override ConsoleColor BackgroundColor { get; set; } = ConsoleColor.Black;
  public override ConsoleColor ForegroundColor { get; set; } = ConsoleColor.Gray;
  public override Size BufferSize { get; set; } = new Size(120, 3000);
  public override Size WindowSize { get; set; } = new Size(120, 50);
  public override Size MaxPhysicalWindowSize => new Size(120, 60);
  public override Size MaxWindowSize => new Size(120, 60);
  public override Coordinates CursorPosition { get; set; }
  public override Coordinates WindowPosition { get; set; }
  public override int CursorSize { get; set; } = 25;
  public override string WindowTitle { get; set; } = "";
  public override bool KeyAvailable => false;
  public override KeyInfo ReadKey(ReadKeyOptions options) => new KeyInfo(13, '\r', 0, true);
  public override void FlushInputBuffer() { }
  public override BufferCell[,] GetBufferContents(Rectangle r) => new BufferCell[0, 0];
  public override void ScrollBufferContents(Rectangle s, Coordinates d, Rectangle c, BufferCell f) { }
  public override void SetBufferContents(Coordinates o, BufferCell[,] c) { }
  public override void SetBufferContents(Rectangle r, BufferCell f) { }
}

public class LabUI : PSHostUserInterface {
  static readonly int[] Ansi = { 30, 34, 32, 36, 31, 35, 33, 37, 90, 94, 92, 96, 91, 95, 93, 97 };
  readonly StreamWriter output;
  readonly LabScreen screen = new LabScreen();
  public LabUI(StreamWriter output) { this.output = output; }
  public override PSHostRawUserInterface RawUI => screen;
  static string Paint(ConsoleColor fg, ConsoleColor bg, string s) =>
    "\x1b[" + Ansi[(int)fg] + (bg == ConsoleColor.Black ? "" : ";" + (Ansi[(int)bg] + 10)) + "m" + s + "\x1b[0m";
  public override void Write(string s) => output.Write(s);
  public override void WriteLine() => output.Write("\n");
  public override void WriteLine(string s) => output.Write(s + "\n");
  public override void Write(ConsoleColor fg, ConsoleColor bg, string s) => output.Write(Paint(fg, bg, s));
  public override void WriteLine(ConsoleColor fg, ConsoleColor bg, string s) => output.Write(Paint(fg, bg, s) + "\n");
  public override void WriteErrorLine(string s) => WriteLine(ConsoleColor.Red, ConsoleColor.Black, s);
  public override void WriteWarningLine(string s) => WriteLine(ConsoleColor.Yellow, ConsoleColor.Black, "WARNING: " + s);
  public override void WriteDebugLine(string s) { }
  public override void WriteVerboseLine(string s) { }
  public override void WriteProgress(long id, ProgressRecord record) { }
  public override string ReadLine() => Console.In.ReadLine() ?? "";
  public override SecureString ReadLineAsSecureString() => new SecureString();
  public override Dictionary<string, PSObject> Prompt(string caption, string message, Collection<FieldDescription> fields) {
    var answers = new Dictionary<string, PSObject>();
    foreach (var f in fields) { output.Write(f.Name + ": "); answers[f.Name] = PSObject.AsPSObject(ReadLine()); }
    return answers;
  }
  public override int PromptForChoice(string caption, string message, Collection<ChoiceDescription> choices, int fallback) => fallback;
  public override PSCredential PromptForCredential(string c, string m, string u, string t) => null;
  public override PSCredential PromptForCredential(string c, string m, string u, string t, PSCredentialTypes a, PSCredentialUIOptions o) => null;
}
