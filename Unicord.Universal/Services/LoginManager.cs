using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading.Tasks;
using DSharpPlus.Entities;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Windows.Web.Http;

namespace Unicord.Universal.Services
{
    internal enum LoginResultKind
    {
        /// <summary>
        /// Discord handed us a token, we're done.
        /// </summary>
        Success,
        /// <summary>
        /// The account has TOTP two factor enabled, the ticket needs exchanging for a token.
        /// </summary>
        TwoFactorRequired,
        /// <summary>
        /// Discord wants a captcha solving before it'll consider the attempt.
        /// </summary>
        CaptchaRequired,
        /// <summary>
        /// Something went wrong, <see cref="LoginResult.ErrorMessage"/> says what.
        /// </summary>
        Failed
    }

    internal sealed class LoginResult
    {
        private LoginResult(LoginResultKind kind, string fingerprint)
        {
            Kind = kind;
            Fingerprint = fingerprint;
        }

        public LoginResultKind Kind { get; }

        /// <summary>
        /// The fingerprint this attempt was made with. Every step of a single login flow has to
        /// reuse it, so it's handed back on every result.
        /// </summary>
        public string Fingerprint { get; }

        /// <summary>
        /// The user token, when <see cref="Kind"/> is <see cref="LoginResultKind.Success"/>.
        /// </summary>
        public string Token { get; private set; }

        /// <summary>
        /// The MFA ticket, when <see cref="Kind"/> is <see cref="LoginResultKind.TwoFactorRequired"/>.
        /// </summary>
        public string Ticket { get; private set; }

        public string LoginInstanceId { get; private set; }

        /// <summary>
        /// The challenge to hand to a <see cref="Unicord.Universal.Dialogs.CaptchaRequestDialog"/>, when
        /// <see cref="Kind"/> is <see cref="LoginResultKind.CaptchaRequired"/>.
        /// </summary>
        public DiscordCaptchaRequest CaptchaRequest { get; private set; }

        /// <summary>
        /// The captcha session Discord ties the challenge to; the answer has to come back with it
        /// (DiscordCaptchaRequest has no field for it).
        /// </summary>
        public string CaptchaSessionId { get; private set; }

        /// <summary>
        /// Discord's JSON error code, if it sent one.
        /// </summary>
        public int ErrorCode { get; private set; }

        public string ErrorMessage { get; private set; }

        /// <summary>
        /// Seconds to wait before retrying, when Discord rate limited the attempt. Zero otherwise.
        /// </summary>
        public double RetryAfter { get; private set; }

        internal static LoginResult Success(string token, string fingerprint)
            => new LoginResult(LoginResultKind.Success, fingerprint) { Token = token };

        internal static LoginResult TwoFactor(string ticket, string loginInstanceId, string fingerprint)
            => new LoginResult(LoginResultKind.TwoFactorRequired, fingerprint) { Ticket = ticket, LoginInstanceId = loginInstanceId };

        internal static LoginResult Captcha(DiscordCaptchaRequest request, string sessionId, string fingerprint)
            => new LoginResult(LoginResultKind.CaptchaRequired, fingerprint) { CaptchaRequest = request, CaptchaSessionId = sessionId };

        internal static LoginResult Failed(string message, int code = 0, string fingerprint = null, double retryAfter = 0)
            => new LoginResult(LoginResultKind.Failed, fingerprint) { ErrorMessage = message, ErrorCode = code, RetryAfter = retryAfter };
    }

    /// <summary>
    /// Logs in with an email/phone number and password, rather than a token.
    /// Ported from Discord Classic's DCLoginManager.
    /// </summary>
    internal static class LoginManager
    {
        // these mirror DSharpPlus' Endpoints/ClientProperties, which we can't touch from here.
        private const string API_BASE_URI = "https://discord.com/api/v9";
        private const string FINGERPRINT_ENDPOINT = "/auth/fingerprint";
        private const string LOGIN_ENDPOINT = "/auth/login";
        private const string MFA_TOTP_ENDPOINT = "/auth/mfa/totp";
        private const int CLIENT_BUILD_NUMBER = 325421;

        private static readonly Lazy<HttpClient> _client
            = new Lazy<HttpClient>(CreateClient);

        /// <summary>
        /// Asks Discord for a fingerprint, which identifies this login attempt across its steps.
        /// </summary>
        public static async Task<string> GetFingerprintAsync()
        {
            var (_, json) = await PostAsync(FINGERPRINT_ENDPOINT, new JObject(), null);
            return json?["fingerprint"]?.ToObject<string>();
        }

        /// <summary>
        /// Attempts to log in with a set of credentials.
        /// </summary>
        /// <param name="login">An email address or phone number.</param>
        /// <param name="password">The account's password.</param>
        /// <param name="fingerprint">A fingerprint from a previous attempt, if any. One is fetched when null.</param>
        /// <param name="captchaRequest">The challenge <paramref name="captchaSolution"/> answers, if any.</param>
        /// <param name="captchaSolution">A solved captcha, when retrying a <see cref="LoginResultKind.CaptchaRequired"/> attempt.</param>
        public static async Task<LoginResult> LoginAsync(
            string login,
            string password,
            string fingerprint = null,
            DiscordCaptchaRequest captchaRequest = null,
            string captchaSolution = null,
            string captchaSessionId = null)
        {
            if (string.IsNullOrWhiteSpace(fingerprint))
            {
                fingerprint = await GetFingerprintAsync();
                if (string.IsNullOrWhiteSpace(fingerprint))
                    return LoginResult.Failed(null);
            }

            var payload = JObject.FromObject(new
            {
                login,
                password,
                undelete = false,
                login_source = (string)null,
                gift_code_sku_id = (string)null
            });

            var headers = new Dictionary<string, string> { ["X-Fingerprint"] = fingerprint };

            if (!string.IsNullOrWhiteSpace(captchaSolution))
            {
                payload["captcha_key"] = captchaSolution;
                headers["X-Captcha-Key"] = captchaSolution;

                if (!string.IsNullOrWhiteSpace(captchaRequest?.RequestToken))
                {
                    payload["captcha_rqtoken"] = captchaRequest.RequestToken;
                    headers["X-Captcha-Rqtoken"] = captchaRequest.RequestToken;
                }

                if (!string.IsNullOrWhiteSpace(captchaSessionId))
                    headers["X-Captcha-Session-Id"] = captchaSessionId;
            }

            var (status, json) = await PostAsync(LOGIN_ENDPOINT, payload, headers);
            if (json == null)
                return LoginResult.Failed(null, 0, fingerprint);

            var token = json["token"]?.ToObject<string>();
            if (!string.IsNullOrWhiteSpace(token))
                return LoginResult.Success(token, fingerprint);

            // two factor challenges come back as a ticket to exchange for a token
            var ticket = json["ticket"]?.ToObject<string>();
            if (!string.IsNullOrWhiteSpace(ticket))
                return LoginResult.TwoFactor(ticket, json["login_instance_id"]?.ToObject<string>(), fingerprint);

            if (json["captcha_key"] is JArray)
                return LoginResult.Captcha(json.ToObject<DiscordCaptchaRequest>(), json["captcha_session_id"]?.ToObject<string>(), fingerprint);

            return Failure(json, status, fingerprint);
        }

        /// <summary>
        /// Exchanges a TOTP code and the ticket from a two factor challenge for a token.
        /// </summary>
        public static async Task<LoginResult> LoginTwoFactorAsync(string code, string ticket, string fingerprint, string loginInstanceId)
        {
            var payload = JObject.FromObject(new
            {
                code,
                ticket,
                login_source = (string)null,
                gift_code_sku_id = (string)null,
                login_instance_id = string.IsNullOrWhiteSpace(loginInstanceId) ? null : loginInstanceId
            });

            var headers = new Dictionary<string, string> { ["X-Fingerprint"] = fingerprint };
            var (status, json) = await PostAsync(MFA_TOTP_ENDPOINT, payload, headers);
            if (json == null)
                return LoginResult.Failed(null, 0, fingerprint);

            var token = json["token"]?.ToObject<string>();
            if (!string.IsNullOrWhiteSpace(token))
                return LoginResult.Success(token, fingerprint);

            return Failure(json, status, fingerprint);
        }

        private static async Task<(HttpStatusCode Status, JObject Json)> PostAsync(
            string endpoint, JObject payload, IDictionary<string, string> headers)
        {
            try
            {
                using (var request = new HttpRequestMessage(HttpMethod.Post, new Uri(API_BASE_URI + endpoint)))
                {
                    // fully qualified, System.Text has a UnicodeEncoding of its own
                    request.Content = new HttpStringContent(
                        payload.ToString(Formatting.None), Windows.Storage.Streams.UnicodeEncoding.Utf8, "application/json");

                    if (headers != null)
                    {
                        foreach (var header in headers)
                            request.Headers.TryAppendWithoutValidation(header.Key, header.Value);
                    }

                    using (var response = await _client.Value.SendRequestAsync(request))
                    {
                        var body = await response.Content.ReadAsStringAsync();

                        try
                        {
                            return (response.StatusCode, JObject.Parse(body));
                        }
                        catch (JsonException)
                        {
                            return (response.StatusCode, null);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.LogError(ex);
                return (default(HttpStatusCode), null);
            }
        }

        private static LoginResult Failure(JObject json, HttpStatusCode status, string fingerprint)
        {
            var retryAfter = status == HttpStatusCode.TooManyRequests
                ? json["retry_after"]?.ToObject<double>() ?? 0
                : 0;

            return LoginResult.Failed(
                GetErrorMessage(json),
                json["code"]?.ToObject<int>() ?? 0,
                fingerprint,
                retryAfter);
        }

        /// <summary>
        /// Digs the most specific message out of a Discord error body. Form errors are nested
        /// arbitrarily deep under the field they belong to, so they're collected recursively.
        /// </summary>
        private static string GetErrorMessage(JObject json)
        {
            var messages = new List<string>();
            CollectFormErrors(json["errors"], messages);

            if (messages.Count != 0)
                return string.Join(Environment.NewLine, messages);

            var message = json["message"]?.ToObject<string>();
            return string.IsNullOrWhiteSpace(message) ? null : message;
        }

        private static void CollectFormErrors(JToken token, List<string> messages)
        {
            if (!(token is JObject obj))
                return;

            foreach (var property in obj.Properties())
            {
                if (property.Name == "_errors" && property.Value is JArray errors)
                {
                    foreach (var error in errors)
                    {
                        var message = error["message"]?.ToObject<string>();
                        if (!string.IsNullOrWhiteSpace(message))
                            messages.Add(message);
                    }
                }
                else
                {
                    CollectFormErrors(property.Value, messages);
                }
            }
        }

        private static HttpClient CreateClient()
        {
            var client = new HttpClient();
            var headers = client.DefaultRequestHeaders;

            headers.TryAppendWithoutValidation("Accept", "*/*");
            headers.TryAppendWithoutValidation("User-Agent", GetUserAgent());
            headers.TryAppendWithoutValidation("X-Super-Properties", GetSuperPropertiesBase64());
            headers.TryAppendWithoutValidation("X-Discord-Locale", CultureInfo.CurrentCulture.Name);
            headers.TryAppendWithoutValidation("Referer", "https://discord.com/login");

            return client;
        }

        /// <summary>
        /// Discord's auth endpoints are picky about looking like a real client, so this matches
        /// what DSharpPlus sends once we're actually connected.
        /// </summary>
        private static string GetSuperPropertiesBase64()
        {
            var properties = new JObject
            {
                ["os"] = "Windows",
                ["browser"] = "Chrome",
                ["device"] = "",
                ["system_locale"] = CultureInfo.CurrentCulture.Name,
                ["browser_user_agent"] = GetUserAgent(),
                ["browser_version"] = $"{GetBrowserVersion()}.0.0.0",
                ["os_version"] = "10",
                ["referrer"] = "",
                ["referring_domain"] = "",
                ["referrer_current"] = "",
                ["referring_domain_current"] = "",
                ["release_channel"] = "stable",
                ["client_build_number"] = CLIENT_BUILD_NUMBER,
                ["client_event_source"] = JValue.CreateNull()
            };

            return Convert.ToBase64String(Encoding.UTF8.GetBytes(properties.ToString(Formatting.None)));
        }

        private static string GetUserAgent()
            => $"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{GetBrowserVersion()}.0.0.0 Safari/537.36";

        private static int GetBrowserVersion()
            => 70 + ((DateTime.Now.Year - 2020) * 12) + DateTime.Now.Month;
    }
}
