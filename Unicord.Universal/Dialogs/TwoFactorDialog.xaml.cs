using Unicord.Universal.Services;
using Windows.ApplicationModel.Resources;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;

// The Content Dialog item template is documented at https://go.microsoft.com/fwlink/?LinkId=234238

namespace Unicord.Universal.Dialogs
{
    /// <summary>
    /// Exchanges a TOTP code for a token after Discord issues a two factor challenge.
    /// </summary>
    public sealed partial class TwoFactorDialog : ContentDialog
    {
        private const int CODE_LENGTH = 6;

        private readonly string _ticket;
        private readonly string _fingerprint;
        private readonly string _loginInstanceId;
        private readonly ResourceLoader _strings
            = ResourceLoader.GetForViewIndependentUse("LoginPage");

        /// <summary>
        /// The token the code was exchanged for, or null if the dialog was cancelled.
        /// </summary>
        public string Token { get; private set; }

        internal TwoFactorDialog(LoginResult result)
        {
            InitializeComponent();

            _ticket = result.Ticket;
            _fingerprint = result.Fingerprint;
            _loginInstanceId = result.LoginInstanceId;
        }

        private void ContentDialog_Loaded(object sender, RoutedEventArgs e)
        {
            CodeTextBox.Focus(FocusState.Programmatic);
        }

        private void CodeTextBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            IsPrimaryButtonEnabled = CodeTextBox.Text.Trim().Length == CODE_LENGTH;
        }

        private async void ContentDialog_PrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
        {
            var deferral = args.GetDeferral();
            SetLoading(true);

            try
            {
                var result = await LoginManager.LoginTwoFactorAsync(
                    CodeTextBox.Text.Trim(), _ticket, _fingerprint, _loginInstanceId);

                SetLoading(false);

                if (result.Kind == LoginResultKind.Success)
                {
                    Token = result.Token;
                    return;
                }

                // keep the dialog up so the code can be retyped
                args.Cancel = true;

                ErrorTextBlock.Text = string.IsNullOrWhiteSpace(result.ErrorMessage)
                    ? _strings.GetString("TwoFactorFailedError")
                    : result.ErrorMessage;
                ErrorTextBlock.Visibility = Visibility.Visible;

                CodeTextBox.Text = string.Empty;
                CodeTextBox.Focus(FocusState.Programmatic);
            }
            finally
            {
                SetLoading(false);
                deferral.Complete();
            }
        }

        private void SetLoading(bool loading)
        {
            IsEnabled = !loading;
        }
    }
}
