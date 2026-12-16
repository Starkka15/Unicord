using System;
using System.Globalization;
using System.Threading.Tasks;
using DSharpPlus;
using DSharpPlus.Entities;
using DSharpPlus.EventArgs;
using Microsoft.Web.WebView2.Core;
using Unicord.Universal.Dialogs;
using Unicord.Universal.Extensions;
using Unicord.Universal.Services;
using Unicord.Universal.Utilities;
using Windows.ApplicationModel.Resources;
using Windows.Security.Credentials;
using Windows.System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Input;

namespace Unicord.Universal.Pages
{
    public sealed partial class LoginPage : Page
    {
        // discord will happily hand us a fresh captcha for every attempt, so don't loop forever
        private const int MAX_LOGIN_ATTEMPTS = 3;

        private readonly ResourceLoader _strings
            = ResourceLoader.GetForViewIndependentUse("LoginPage");

        public LoginPage()
        {
            InitializeComponent();
        }

        private void CredentialBox_KeyDown(object sender, KeyRoutedEventArgs e)
        {
            if (e.Key != VirtualKey.Enter)
                return;

            e.Handled = true;

            if (sender == EmailTextBox)
                PasswordTextBox.Focus(FocusState.Programmatic);
            else
                LoginButton_Click(sender, null);
        }

        private async void LoginButton_Click(object sender, RoutedEventArgs e)
        {
            var login = EmailTextBox.Text?.Trim();
            var password = PasswordTextBox.Password;

            if (string.IsNullOrWhiteSpace(login) || string.IsNullOrWhiteSpace(password))
            {
                ShowError(_strings.GetString("MissingCredentialsError"));
                return;
            }

            HideError();
            SetLoading(true);

            try
            {
                var token = await GetTokenAsync(login, password);
                if (token == null)
                    return;

                PasswordTextBox.Password = string.Empty;
                await TryLoginAsync(token);
            }
            catch (Exception ex)
            {
                Logger.LogError(ex);
                ShowError(_strings.GetString("LoginFailedError"));
            }
            finally
            {
                SetLoading(false);
            }
        }

        /// <summary>
        /// Runs the credential login flow, handling captcha and two factor challenges as they come
        /// up. Returns null if the user backed out, or the attempt failed.
        /// </summary>
        private async Task<string> GetTokenAsync(string login, string password)
        {
            string fingerprint = null;
            DiscordCaptchaRequest captchaRequest = null;
            string captchaSolution = null;
            string captchaSessionId = null;

            for (var attempt = 0; attempt < MAX_LOGIN_ATTEMPTS; attempt++)
            {
                var result = await LoginManager.LoginAsync(login, password, fingerprint, captchaRequest, captchaSolution, captchaSessionId);
                fingerprint = result.Fingerprint;

                switch (result.Kind)
                {
                    case LoginResultKind.Success:
                        return result.Token;

                    case LoginResultKind.TwoFactorRequired:
                        var twoFactorDialog = new TwoFactorDialog(result);
                        await twoFactorDialog.ShowAsync();
                        return twoFactorDialog.Token;

                    case LoginResultKind.CaptchaRequired:
                        // ARM has no WebView2, so EdgeCaptchaDialog stands in for CaptchaRequestDialog there
                        if (!EdgeCaptchaDialog.IsNeeded && !IsCaptchaSupported())
                        {
                            ShowError(_strings.GetString("CaptchaUnsupportedError"));
                            return null;
                        }

                        captchaRequest = result.CaptchaRequest;
                        captchaSessionId = result.CaptchaSessionId;
                        captchaSolution = await EdgeCaptchaDialog.SolveAsync(captchaRequest);

                        if (string.IsNullOrWhiteSpace(captchaSolution))
                        {
                            ShowError(_strings.GetString("CaptchaCancelledError"));
                            return null;
                        }

                        continue;

                    default:
                        ShowError(GetErrorMessage(result));
                        return null;
                }
            }

            ShowError(_strings.GetString("LoginFailedError"));
            return null;
        }

        /// <summary>
        /// <see cref="CaptchaRequestDialog"/> renders hCaptcha in a WebView2, which is Edge under
        /// the hood and doesn't exist on Windows 10 Mobile. Asking the runtime for its version is
        /// the cheapest way to find out, and beats faulting inside the dialog's Loaded handler.
        /// </summary>
        private static bool IsCaptchaSupported()
        {
            try
            {
                return !string.IsNullOrEmpty(CoreWebView2Environment.GetAvailableBrowserVersionString(null));
            }
            catch
            {
                Logger.Log("No WebView2 runtime, captchas can't be solved on this device.");
                return false;
            }
        }

        /// <summary>
        /// Turns a failed <see cref="LoginResult"/> into something worth reading. Discord's own
        /// form errors are the most specific, so they win, otherwise we explain the error code.
        /// </summary>
        private string GetErrorMessage(LoginResult result)
        {
            if (result.RetryAfter > 0)
            {
                return string.Format(
                    CultureInfo.CurrentCulture,
                    _strings.GetString("RateLimitedError"),
                    Math.Ceiling(result.RetryAfter));
            }

            if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
                return result.ErrorMessage;

            switch (result.ErrorCode)
            {
                case 10004: return _strings.GetString("AccountNotFoundError");
                case 20016: return _strings.GetString("EmailVerificationRequiredError");
                case 40002: return _strings.GetString("PhoneVerificationRequiredError");
                case 50035: return _strings.GetString("InvalidCredentialsError");
                default: return _strings.GetString("LoginFailedError");
            }
        }

        private async void TokenLoginButton_Click(object sender, RoutedEventArgs e)
        {
            var mainPage = this.FindParent<MainPage>();
            mainPage?.ShowConnectingOverlay();

            var dialog = new TokenDialog();
            await dialog.ShowAsync();

            if (!string.IsNullOrWhiteSpace(dialog.Token))
            {
                await TryLoginAsync(dialog.Token);
            }
            else
            {
                mainPage?.HideConnectingOverlay();
            }
        }

        private async void QrLoginButton_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new QrLoginDialog();
            _ = dialog.ShowAsync();
            var token = await dialog.Completion;

            if (string.IsNullOrWhiteSpace(token))
                return;

            // The token is Unicord's own session and known to be good, so keep it now: a large account's first
            // READY can take minutes on a phone, and a token kept only at READY is lost if the app closes first.
            new PasswordVault().Add(new PasswordCredential(Constants.TOKEN_IDENTIFIER, "Default", token));
            await TryLoginAsync(token);
        }

        private async Task TryLoginAsync(string token)
        {
            Task OnReady(DiscordClient client, ReadyEventArgs e)
            {
                var vault = new PasswordVault();
                vault.Add(new PasswordCredential(Constants.TOKEN_IDENTIFIER, "Default", token));

                return Task.CompletedTask;
            }

            var mainPage = this.FindParent<MainPage>();

            try
            {
                token = token.Trim('"').Trim();

                if (string.IsNullOrWhiteSpace(token))
                    throw new ArgumentException("Your token cannot be empty! If you were logging in via the browser, try using your token.");

                mainPage.ShowConnectingOverlay();
                await DiscordManager.LoginAsync(token, OnReady, App.LoginError, false);

                Frame.Navigate(typeof(DiscordPage));
            }
            catch (Exception ex)
            {
                await UIUtilities.ShowErrorDialogAsync("Failed to login!", ex.Message);
                mainPage.HideConnectingOverlay();
            }
        }

        private void SetLoading(bool loading)
        {
            LoginButton.IsEnabled = !loading;
            TokenLoginButton.IsEnabled = !loading;
            EmailTextBox.IsEnabled = !loading;
            PasswordTextBox.IsEnabled = !loading;
            LoginProgress.Visibility = loading ? Visibility.Visible : Visibility.Collapsed;
        }

        private void ShowError(string message)
        {
            ErrorTextBlock.Text = message;
            ErrorTextBlock.Visibility = Visibility.Visible;
        }

        private void HideError()
        {
            ErrorTextBlock.Visibility = Visibility.Collapsed;
        }

        private void Page_Loaded(object sender, RoutedEventArgs e)
        {
            var mainPage = this.FindParent<MainPage>();
            mainPage.HideConnectingOverlay();
        }
    }
}
