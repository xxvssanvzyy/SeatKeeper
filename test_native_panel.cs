using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class PanelAnimationTests
{
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        internal int Left, Top, Right, Bottom;
    }

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr window, out NativeRect rect);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);

    [STAThread]
    private static int Main()
    {
        Application.EnableVisualStyles();
        using (var form = new Form())
        using (var animation = new PanelHeightAnimation(form))
        using (var context = new ApplicationContext())
        using (var runner = new Timer { Interval = 1 })
        {
            int result = 1;
            runner.Tick += async delegate
            {
                runner.Stop();
                try
                {
                    await Verify(form, animation);
                    Console.WriteLine("PASS: same hidden HWND resized smoothly for tabs and work-area-constrained dialogs.");
                    result = 0;
                }
                catch (Exception error) { Console.Error.WriteLine(error); }
                finally { context.ExitThread(); }
            };
            runner.Start();
            Application.Run(context);
            return result;
        }
    }

    private static async Task Verify(Form form, PanelHeightAnimation animation)
    {
        var area = Screen.PrimaryScreen.WorkingArea;
        form.SetBounds(area.Left + 30, area.Top + 30, 420, 255);
        IntPtr handle = form.Handle;
        Require(!IsWindowVisible(handle), "Fixture must remain hidden.");
        NativeRect atStart, atEnd;
        Require(GetWindowRect(handle, out atStart), "Initial native rectangle unavailable.");
        var sizes = new List<NativeRect>();
        form.SizeChanged += delegate
        {
            NativeRect rect;
            if (GetWindowRect(handle, out rect))
                sizes.Add(rect);
        };

        var clock = Stopwatch.StartNew();
        Require(await Fit(animation, 420, true), "Growth was canceled.");
        Require(clock.ElapsedMilliseconds >= 210, "Growth completed before its animation.");
        Require(GetWindowRect(handle, out atEnd), "Final native rectangle unavailable.");
        Require(sizes.Count >= 3, "Native growth did not pass through intermediate heights.");
        Require(atEnd.Bottom > atStart.Bottom && atEnd.Bottom <= area.Bottom, "Growth exceeded work area.");
        int previous = atStart.Bottom;
        foreach (var rect in sizes)
        {
            Require(rect.Left == atStart.Left && rect.Right == atStart.Right && rect.Top == atStart.Top,
                "Native animation moved the top or changed width.");
            Require(rect.Bottom >= previous, "Native growth reversed direction.");
            previous = rect.Bottom;
        }

        sizes.Clear();
        var pending = Fit(animation, 220, true);
        await Task.Delay(45);
        Require(await Fit(animation, 280, false), "Latest immediate resize failed.");
        Require(!await pending, "Superseded animation was reported as handled.");

        form.SetBounds(atStart.Left, area.Bottom - 280, form.Width, 260);
        NativeRect anchor, open, closed;
        Require(GetWindowRect(handle, out anchor), "Modal anchor unavailable.");
        sizes.Clear();
        Require(await Fit(animation, 530, true, modal: true), "Modal growth failed.");
        Require(GetWindowRect(handle, out open), "Modal rectangle unavailable.");
        Require(open.Top < anchor.Top && open.Bottom <= area.Bottom, "Modal did not shift into the work area.");
        Require(sizes.Count >= 3, "Modal growth did not use intermediate native heights.");
        foreach (var rect in sizes)
        {
            Require(rect.Left == anchor.Left && rect.Right == anchor.Right,
                "Modal animation changed width or horizontal position.");
            Require(rect.Top >= area.Top && rect.Bottom <= area.Bottom, "Modal frame left the work area.");
        }

        Require(await Fit(animation, 380, true, modal: true), "Modal size update failed.");
        Require(await Fit(animation, 225, true), "Modal close failed.");
        Require(GetWindowRect(handle, out closed) && closed.Top == anchor.Top,
            "Closing the modal did not restore the pre-modal top.");

        Require(await Fit(animation, 530, false, modal: true), "Second modal open failed.");
        form.Top += 12;
        int manuallyMovedTop = form.Top;
        Require(await Fit(animation, 225, false), "Closing the moved window failed.");
        Require(form.Top == manuallyMovedTop, "Closing the modal overrode a manual move.");
        Require(form.Handle == handle && !IsWindowVisible(handle), "Animation changed native window identity.");
    }

    private static Task<bool> Fit(PanelHeightAnimation animation, int height, bool animate, bool modal = false)
    {
        var result = new TaskCompletionSource<bool>();
        animation.Fit(height, 1, animate, handled => result.SetResult(handled), modal);
        return result.Task;
    }

    private static void Require(bool success, string message)
    {
        if (!success)
            throw new InvalidOperationException(message);
    }
}
