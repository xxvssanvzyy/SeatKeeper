using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("萨卡兹哨兵安装程序")]
[assembly: AssemblyProduct("萨卡兹哨兵")]
[assembly: AssemblyVersion("1.10.0.0")]
[assembly: AssemblyFileVersion("1.10.0.0")]

static class SentinelSetup
{
    [STAThread]
    static int Main(string[] args)
    {
        bool quiet = Array.Exists(args, a => a == "--quiet");
        string stage = Path.Combine(Path.GetTempPath(), "SentinelSetup-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(stage);
            Assembly asm = Assembly.GetExecutingAssembly();
            foreach (string name in new[] { "payload.zip", "install.ps1" })
            {
                using (Stream s = asm.GetManifestResourceStream(name))
                {
                    if (s == null) throw new Exception("安装资源缺失：" + name);
                    using (FileStream f = File.Create(Path.Combine(stage, name))) s.CopyTo(f);
                }
            }
            string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo
            {
                FileName = ps,
                Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \""
                            + Path.Combine(stage, "install.ps1") + "\"" + (quiet ? " -Quiet" : ""),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                WorkingDirectory = stage
            };
            using (Process p = Process.Start(psi))
            {
                var outputTask = p.StandardOutput.ReadToEndAsync();
                var errorTask = p.StandardError.ReadToEndAsync();
                p.WaitForExit();
                if (quiet && outputTask.Wait(750) && outputTask.Result.Length != 0)
                    Console.Write(outputTask.Result);
                if (p.ExitCode != 0 && errorTask.Wait(750) && errorTask.Result.Trim().Length != 0)
                    ShowError(errorTask.Result.Trim(), quiet);
                return p.ExitCode;
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message, quiet);
            return 1;
        }
        finally
        {
            try { if (Directory.Exists(stage)) Directory.Delete(stage, true); } catch { }
        }
    }

    static void ShowError(string error, bool quiet)
    {
        if (!quiet)
            MessageBox.Show("安装未完成：" + error, "萨卡兹哨兵", MessageBoxButtons.OK, MessageBoxIcon.Error);
        else
            Console.Error.WriteLine(error);
    }
}
