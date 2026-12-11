// Compile with SentinelPanel.cs, selecting PanelWebViewTests as Main. This smoke
// never shows the form. It needs the installed WebView2 Runtime and the same SDK
// assemblies as the application. Arguments: ui.html and a fresh test profile path.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class PanelWebViewTests
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Frame
    {
        public int Left, Top, Right, Bottom;
        public int Width { get { return Right - Left; } }
        public int Height { get { return Bottom - Top; } }
    }

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr window, out Frame frame);

    private static Frame Measure(Form form)
    {
        Frame frame;
        if (form.Visible || !GetWindowRect(form.Handle, out frame))
            throw new InvalidOperationException("Expected an invisible HWND for the fixture.");
        return frame;
    }

    private static async Task WaitFor(SentinelPanel form, string expression, string what)
    {
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < 5000)
        {
            if (await form.Browser.CoreWebView2.ExecuteScriptAsync(expression) == "true")
                return;
            await Task.Delay(20);
        }
        throw new InvalidOperationException("Timed out waiting for " + what);
    }

    private static async Task VerifySlide(SentinelPanel form, string target, bool growing)
    {
        var initial = Measure(form);
        var metrics = new List<Frame> { initial };
        var script = "document.querySelector('#tab-" + target + "').click(); " +
            "document.querySelector('#drawer').classList.contains('switching') && " +
            "document.querySelector('#drawerContent').inert";
        var started = await form.Browser.CoreWebView2.ExecuteScriptAsync(script);
        if (started != "true")
            throw new InvalidOperationException("Embedded page did not enter a guarded native resize.");
        var clock = Stopwatch.StartNew();
        var settled = false;
        while (clock.ElapsedMilliseconds < 4000)
        {
            metrics.Add(Measure(form));
            script = "document.querySelector('#tab-" + target + "').getAttribute('aria-selected')==='true' && " +
                "!document.querySelector('#drawerContent').inert && " +
                "!document.querySelector('#drawer').classList.contains('switching')";
            if (await form.Browser.CoreWebView2.ExecuteScriptAsync(script) == "true")
            {
                settled = true;
                break;
            }
            await Task.Delay(12);
        }
        if (!settled) throw new InvalidOperationException("The native resize ACK did not reveal the selected page.");
        var end = Measure(form);
        metrics.Add(end);
        int travel = end.Height - initial.Height;
        if ((growing ? travel : -travel) < 20)
            throw new InvalidOperationException("Expected window travel of at least 20 px.");
        int min = Math.Min(initial.Height, end.Height), max = Math.Max(initial.Height, end.Height);
        var intermediate = metrics.Select(frame => frame.Height).Distinct().Count(height => height > min && height < max);
        if (intermediate < 3 || metrics.Any(frame => frame.Width != initial.Width || frame.Top != initial.Top))
            throw new InvalidOperationException("The real HWND did not slide at fixed width and top: " +
                String.Join(",", metrics.Select(frame => frame.Height).Distinct()));
        Console.WriteLine("Hidden WebView2 {0}: {1}px travel, {2} intermediate heights, width {3}px",
            target, travel, intermediate, initial.Width);
    }

    private static async Task VerifyQrModal(SentinelPanel form, bool opening)
    {
        IntPtr handle = form.Handle;
        Frame initial = Measure(form);
        var frames = new List<Frame> { initial };
        var browser = form.Browser.CoreWebView2;
        var clock = Stopwatch.StartNew();
        long lastResize = 0;
        bool settled = false;
        var outgoing = new List<string>();
        EventHandler<Microsoft.Web.WebView2.Core.CoreWebView2WebMessageReceivedEventArgs> trace =
            (sender, args) => outgoing.Add(clock.ElapsedMilliseconds + "ms " + args.WebMessageAsJson);
        browser.WebMessageReceived += trace;
        using (var sampler = new System.Windows.Forms.Timer { Interval = 12 })
        {
            sampler.Tick += delegate
            {
                Frame frame = Measure(form);
                if (frame.Height != frames.Last().Height) lastResize = clock.ElapsedMilliseconds;
                frames.Add(frame);
            };
            sampler.Start();
            try
            {
                await browser.ExecuteScriptAsync("document.querySelector('#" + (opening ? "scanQr" : "qrClose") + "').click()");
                while (clock.ElapsedMilliseconds < 5500)
                {
                    var state = await browser.ExecuteScriptAsync(@"(() => {
                const dialog=document.querySelector('#qrDialog');
                const control=document.querySelector('#qrInterface');
                const image=document.querySelector('#qrImage');
                const box=dialog.getBoundingClientRect();
                const shown=dialog.open && !control.closest('[inert]') && getComputedStyle(control).visibility==='visible';
                if(shown && (box.top < 0 || box.bottom > innerHeight+1))return 'clipped';
                if(shown && !image.hidden && image.naturalWidth>0)return 'shown';
                return dialog.open ? 'pending' : 'closed';
            })()");
                    if (state == "\"clipped\"")
                        throw new InvalidOperationException("QR controls were visible outside the current native viewport.");
                    settled = state == (opening ? "\"shown\"" : "\"closed\"");
                    if (settled && lastResize > 0 && clock.ElapsedMilliseconds - lastResize >= 95) break;
                    await Task.Delay(12);
                }
            }
            finally
            {
                sampler.Stop();
                browser.WebMessageReceived -= trace;
            }
        }
        if (!settled) throw new InvalidOperationException("QR modal did not reach its expected visibility state.");
        var final = Measure(form);
        frames.Add(final);
        var travel = final.Height - initial.Height;
        int min = Math.Min(initial.Height, final.Height), max = Math.Max(initial.Height, final.Height);
        int intermediate = frames.Select(frame => frame.Height).Distinct().Count(height => height > min && height < max);
        if ((opening ? travel : -travel) < 20 || intermediate < 3 || form.Handle != handle ||
            frames.Any(frame => frame.Left != initial.Left || frame.Width != initial.Width))
            throw new InvalidOperationException("QR transition did not animate the same fixed-width window: " +
                String.Join(",", frames.Select(frame => frame.Height).Distinct()) + "; bridge: " + String.Join("; ", outgoing));
        Console.WriteLine("Hidden WebView2 QR {0}: {1}px travel, {2} intermediate heights, width {3}px",
            opening ? "open" : "close", travel, intermediate, initial.Width);
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 2)
        {
            Console.Error.WriteLine("Usage: test_native_panel_host.exe <ui.html> <fresh-profile-directory>");
            return 2;
        }
        string image = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(args[0])), "icon-256.png");
        using (var server = new PanelFixtureServer(File.ReadAllText(args[0]), Convert.ToBase64String(File.ReadAllBytes(image))))
        using (var form = new SentinelPanel(server.Address, Path.GetFullPath(args[1])))
        using (var app = new ApplicationContext())
        using (var timeout = new System.Windows.Forms.Timer { Interval = 18000 })
        {
            int result = 1;
            timeout.Tick += delegate
            {
                timeout.Stop();
                Console.Error.WriteLine("Hidden native WebView2 smoke timed out.");
                app.ExitThread();
            };
            EventHandler start = null;
            start = async delegate
            {
                Application.Idle -= start;
                try
                {
                    Measure(form);
                    await form.InitializeAsync();
                    await WaitFor(form, "document.readyState==='complete' && " +
                        "document.querySelector('#status')?.textContent.includes('手机在线') && " +
                        "!document.querySelector('#drawerContent').inert", "embedded panel ready");
                    await Task.Delay(250);
                    await VerifySlide(form, "lock", true);
                    await VerifySlide(form, "general", false);
                    var beforeModal = Measure(form);
                    await VerifyQrModal(form, true);
                    await VerifyQrModal(form, false);
                    if (Measure(form).Top != beforeModal.Top)
                        throw new InvalidOperationException("The modal transition did not restore the initial window position.");
                    result = 0;
                    Console.WriteLine("PASS: actual hidden WebView2, native HWND resizing and browser ACK bridge");
                }
                catch (Exception error)
                {
                    Console.Error.WriteLine(error);
                }
                finally
                {
                    timeout.Stop();
                    app.ExitThread();
                }
            };
            Application.Idle += start;
            timeout.Start();
            Application.Run(app);
            return result;
        }
    }
}

internal sealed class PanelFixtureServer : IDisposable
{
    private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    private readonly string html;
    private readonly string image;
    public Uri Address { get; private set; }

    public PanelFixtureServer(string html, string image)
    {
        this.html = html;
        this.image = image;
        listener.Start();
        Address = new Uri("http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + "/?native=1");
        Task.Run((Func<Task>)AcceptAsync);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync();
                ThreadPool.QueueUserWorkItem(_ => Respond(client));
            }
        }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
    }

    private void Respond(TcpClient client)
    {
        using (client)
        {
            try
            {
                client.ReceiveTimeout = 3000;
                using (var stream = client.GetStream())
                using (var reader = new StreamReader(stream, Encoding.ASCII))
                {
                    string firstLine = reader.ReadLine();
                    if (firstLine == null) return;
                    string[] parts = firstLine.Split(' ');
                    if (parts.Length < 2 || (parts[0] != "GET" && parts[0] != "POST")) return;
                    string header;
                    int contentLength = 0;
                    while (!String.IsNullOrEmpty(header = reader.ReadLine()))
                    {
                        const string field = "Content-Length:";
                        if (header.StartsWith(field, StringComparison.OrdinalIgnoreCase))
                            Int32.TryParse(header.Substring(field.Length), out contentLength);
                    }
                    if (contentLength < 0 || contentLength > 16384) return;
                    if (contentLength > 0) reader.ReadBlock(new char[contentLength], 0, contentLength);
                    string path = parts[1].Split('?')[0];
                    string status = "200 OK", mime = "application/json", body;
                    if (path == "/") { mime = "text/html"; body = html; }
                    else if (path == "/api/current-network") body = "{\"ok\":true,\"ssid\":\"Fixture Wi-Fi\"}";
                    else if (path == "/api/pair/interfaces")
                        body = "{\"ok\":true,\"interfaces\":[{\"ip\":\"192.0.2.1\",\"name\":\"Test Adapter\"}]}";
                    else if (path == "/api/pair/start")
                    {
                        body = "{\"ok\":true,\"pair_id\":\"fixture\",\"state\":\"waiting\",\"seconds\":120,\"qr_png\":\"" + image + "\"}";
                    }
                    else if (path == "/api/pair/status")
                        body = "{\"ok\":true,\"pair_id\":\"fixture\",\"state\":\"waiting\",\"seconds\":119}";
                    else if (path == "/api/pair/cancel") body = "{\"ok\":true}";
                    else if (path == "/api/panel-state")
                    {
                        body = "{\"version\":\"qa\",\"status\":{\"phase\":\"PRESENT\"},\"log\":[],\"startup\":false," +
                            "\"config\":{\"phone_ip\":\"192.0.2.31\",\"phone_name\":\"Fixture phone\",\"current_ssid\":\"Fixture Wi-Fi\"," +
                            "\"away_seconds\":30,\"pre_lock_delay\":5,\"schedules\":[],\"lock_strategy\":\"compatible\",\"auto_clean\":true}}";
                    }
                    else { status = "404 Not Found"; body = "{}"; }
                    byte[] data = Encoding.UTF8.GetBytes(body);
                    byte[] headers = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\nContent-Type: " + mime +
                        "; charset=utf-8\r\nContent-Length: " + data.Length + "\r\nConnection: close\r\n\r\n");
                    stream.Write(headers, 0, headers.Length);
                    stream.Write(data, 0, data.Length);
                }
            }
            catch (IOException) { }
        }
    }

    public void Dispose() { listener.Stop(); }
}
