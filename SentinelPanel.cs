using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Web;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: System.Reflection.AssemblyProduct("萨卡兹哨兵")]
[assembly: System.Reflection.AssemblyVersion("1.10.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.10.0.0")]

internal static class PanelProgram
{
    [STAThread]
    private static int Main(string[] args)
    {
        Uri address;
        if (args.Length != 1 || !Uri.TryCreate(args[0], UriKind.Absolute, out address)
            || !SentinelPanel.IsLoopback(address) || address.Port < 8777 || address.Port > 8784
            || address.AbsolutePath != "/" || address.Fragment.Length != 0
            || HttpUtility.ParseQueryString(address.Query)["native"] != "1")
        {
            Console.Error.WriteLine("Invalid Sentinel panel URL.");
            return 2;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try
        {
            string appDirectory = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string profile = Path.Combine(appDirectory, "browser_profile", "native");
            using (var panel = new SentinelPanel(address, profile))
            using (var context = new ApplicationContext())
            using (var startup = new Timer { Interval = 1 })
            {
                int result = 1;
                panel.FormClosed += (sender, e) => context.ExitThread();
                startup.Tick += async delegate
                {
                    startup.Stop();
                    try
                    {
                        await panel.InitializeAsync();
                        panel.Show();
                        result = 0;
                    }
                    catch (Exception error)
                    {
                        Console.Error.WriteLine(error.GetBaseException().Message);
                        context.ExitThread();
                    }
                };
                startup.Start();
                Application.Run(context);
                return result;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetBaseException().Message);
            return 1;
        }
    }
}

internal sealed class SentinelPanel : Form
{
    internal const string AppName = "萨卡兹哨兵";
    private readonly Uri address;
    private readonly string profilePath;
    private readonly PanelHeightAnimation animation;
    private readonly TaskCompletionSource<bool> initialFit =
        new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 4096, RecursionLimit = 8 };
    internal WebView2 Browser { get; private set; }

    internal SentinelPanel(Uri address, string profilePath)
    {
        if (!IsLoopback(address))
            throw new ArgumentException("The panel requires a local loopback URL.", "address");
        this.address = address;
        this.profilePath = profilePath;
        BackColor = Color.FromArgb(242, 242, 242);
        AutoScaleMode = AutoScaleMode.None;
        StartPosition = FormStartPosition.Manual;
        MaximizeBox = false;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Browser = new WebView2 { Dock = DockStyle.Fill, DefaultBackgroundColor = BackColor };
        Controls.Add(Browser);
        animation = new PanelHeightAnimation(this);
    }

    internal static bool IsLoopback(Uri value)
    {
        return value != null && value.IsAbsoluteUri && value.Scheme == Uri.UriSchemeHttp
            && value.Host == "127.0.0.1" && value.UserInfo.Length == 0;
    }

    private bool IsPanelOrigin(string value)
    {
        Uri uri;
        return Uri.TryCreate(value, UriKind.Absolute, out uri)
            && IsLoopback(uri) && uri.Port == address.Port;
    }

    internal async Task InitializeAsync()
    {
        var startup = InitializeBrowserAsync();
        if (await Task.WhenAny(startup, Task.Delay(7500)) != startup)
            throw new TimeoutException("WebView2 did not finish opening the settings page.");
        await startup;
        await Task.WhenAny(initialFit.Task, Task.Delay(160));
        Text = AppName;
    }

    private async Task InitializeBrowserAsync()
    {
        Rectangle work = Screen.FromPoint(Cursor.Position).WorkingArea;
        int width = Math.Min(work.Width, 540);
        int height = Math.Min(work.Height, 390);
        Bounds = new Rectangle(Math.Max(work.Left, work.Right - width - 30),
            work.Top + Math.Max(0, (work.Height - height) / 2), width, height);
        double dpiScale = PanelHeightAnimation.DeviceScale(Handle);
        width = Math.Min(work.Width, (int)Math.Ceiling(540 * dpiScale));
        height = Math.Min(work.Height, (int)Math.Ceiling(390 * dpiScale));
        Bounds = new Rectangle(Math.Max(work.Left, work.Right - width - (int)(30 * dpiScale)),
            work.Top + Math.Max(0, (work.Height - height) / 2), width, height);

        var environment = await CoreWebView2Environment.CreateAsync(null, profilePath);
        await Browser.EnsureCoreWebView2Async(environment);
        var core = Browser.CoreWebView2;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreBrowserAcceleratorKeysEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.IsStatusBarEnabled = false;
        core.NavigationStarting += (sender, e) => e.Cancel = !IsPanelOrigin(e.Uri);
        core.FrameNavigationStarting += (sender, e) => e.Cancel = !IsPanelOrigin(e.Uri);
        core.NewWindowRequested += (sender, e) => e.Handled = true;
        core.PermissionRequested += (sender, e) => e.State = CoreWebView2PermissionState.Deny;
        core.WebMessageReceived += OnWebMessage;

        var loaded = new TaskCompletionSource<bool>();
        EventHandler<CoreWebView2NavigationCompletedEventArgs> onNavigation = (sender, e) =>
        {
            if (e.IsSuccess)
                loaded.TrySetResult(true);
            else
                loaded.TrySetException(new InvalidOperationException("Settings navigation failed: " + e.WebErrorStatus));
        };
        core.NavigationCompleted += onNavigation;
        try
        {
            core.Navigate(address.AbsoluteUri);
            await loaded.Task;
        }
        finally
        {
            core.NavigationCompleted -= onNavigation;
        }
    }

    private void OnWebMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (!IsPanelOrigin(e.Source))
            return;
        Dictionary<string, object> message;
        try
        {
            string serialized = e.WebMessageAsJson;
            if (serialized.Length > json.MaxJsonLength)
                return;
            message = json.Deserialize<Dictionary<string, object>>(serialized);
        }
        catch (ArgumentException) { return; }
        catch (InvalidOperationException) { return; }

        object type, id, height, scale, motion, modal;
        if (message == null || !message.TryGetValue("type", out type) || !Equals(type, "fit")
            || !message.TryGetValue("id", out id) || !IsValidId(id))
            return;
        message.TryGetValue("height", out height);
        message.TryGetValue("scale", out scale);
        message.TryGetValue("animate", out motion);
        message.TryGetValue("modal", out modal);
        double cssHeight = Number(height);
        if (!(cssHeight >= 80 && cssHeight <= 12000))
        {
            CompleteFit(id, false);
            return;
        }
        animation.Fit(cssHeight, Number(scale), Equals(motion, true),
            handled => CompleteFit(id, handled), modal: Equals(modal, true));
    }

    private static bool IsValidId(object value)
    {
        var text = value as string;
        return (value is int && (int)value >= 0) || (value is long && (long)value >= 0)
            || (text != null && text.Length > 0 && text.Length <= 64);
    }

    private static double Number(object value)
    {
        return value is int || value is long || value is double || value is decimal
            ? Convert.ToDouble(value) : Double.NaN;
    }

    private void CompleteFit(object id, bool handled)
    {
        if (IsDisposed || Browser.CoreWebView2 == null)
            return;
        if (handled)
            initialFit.TrySetResult(true);
        try { Browser.CoreWebView2.PostWebMessageAsJson(json.Serialize(new { type = "fit-done", id, handled })); }
        catch (InvalidOperationException) { }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && animation != null)
            animation.Dispose();
        base.Dispose(disposing);
    }
}

internal sealed class PanelHeightAnimation : IDisposable
{
    private readonly Form owner;
    private readonly Timer timer = new Timer { Interval = 15 };
    private readonly Stopwatch clock = new Stopwatch();
    private Action<bool> finish;
    private int startHeight;
    private int targetHeight;
    private int startTop;
    private int targetTop;
    private int? modalAnchor;
    private bool restoringAnchor;
    private bool applyingBounds;

    internal PanelHeightAnimation(Form owner)
    {
        this.owner = owner;
        timer.Tick += Step;
        owner.LocationChanged += OwnerLocationChanged;
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr window);

    internal static double DeviceScale(IntPtr window)
    {
        uint dpi = GetDpiForWindow(window);
        return dpi > 0 ? dpi / 96.0 : 1.0;
    }

    internal void Fit(double cssHeight, double scale, bool animate, Action<bool> done, bool modal = false)
    {
        End(false);
        if (owner.IsDisposed || owner.WindowState != FormWindowState.Normal)
        {
            done(false);
            return;
        }
        double dpiScale = DeviceScale(owner.Handle);
        if (!(scale >= 0.25 && scale <= 12))
            scale = dpiScale;
        Rectangle work = Screen.FromHandle(owner.Handle).WorkingArea;
        int minimum = (int)Math.Ceiling(180 * dpiScale);
        if (modal && !modalAnchor.HasValue)
            modalAnchor = owner.Top;
        restoringAnchor = !modal && modalAnchor.HasValue;
        int anchor = modalAnchor.HasValue
            ? Math.Max(work.Top, Math.Min(modalAnchor.Value, work.Bottom - Math.Min(work.Height, minimum)))
            : owner.Top;
        int available = work.Bottom - anchor;
        if (available <= 0)
        {
            done(false);
            return;
        }
        int chrome = Math.Max(0, owner.Height - owner.ClientSize.Height);
        int fittedHeight = (int)Math.Ceiling(cssHeight * scale) + chrome;
        targetHeight = Math.Min(modal ? work.Height : available, Math.Max(minimum, fittedHeight));
        targetTop = modal ? Math.Min(anchor, work.Bottom - targetHeight) : anchor;
        finish = done;
        if (!animate || (Math.Abs(targetHeight - owner.Height) < 2 && Math.Abs(targetTop - owner.Top) < 2))
        {
            ApplyBounds(targetTop, targetHeight);
            End(true);
            return;
        }
        startHeight = owner.Height;
        startTop = owner.Top;
        clock.Restart();
        timer.Start();
    }

    private void Step(object sender, EventArgs e)
    {
        if (owner.IsDisposed || owner.WindowState != FormWindowState.Normal)
        {
            End(false);
            return;
        }
        double progress = Math.Min(1, clock.Elapsed.TotalMilliseconds / 240);
        double remaining = 1 - progress;
        double eased = 1 - remaining * remaining * remaining;
        int top = startTop + (int)Math.Round((targetTop - startTop) * eased);
        int height = startHeight + (int)Math.Round((targetHeight - startHeight) * eased);
        ApplyBounds(top, height);
        if (progress >= 1)
            End(true);
    }

    private void ApplyBounds(int top, int height)
    {
        applyingBounds = true;
        try { owner.SetBounds(owner.Left, top, owner.Width, height, BoundsSpecified.Y | BoundsSpecified.Height); }
        finally { applyingBounds = false; }
    }

    private void OwnerLocationChanged(object sender, EventArgs e)
    {
        if (!applyingBounds)
        {
            modalAnchor = null;
            End(false);
        }
    }

    private void End(bool handled)
    {
        timer.Stop();
        clock.Stop();
        var done = finish;
        finish = null;
        if (handled && restoringAnchor)
            modalAnchor = null;
        restoringAnchor = false;
        if (done != null)
            done(handled);
    }

    public void Dispose()
    {
        owner.LocationChanged -= OwnerLocationChanged;
        End(false);
        timer.Dispose();
    }
}
