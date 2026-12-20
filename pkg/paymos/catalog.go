// Package paymos implements canonical Paymos Merchant API v1 request signing,
// HTTP client operations, fail-closed X-Webhook-Signature verification, RFC 9457
// Problem Details, single-pass O(N) Optional-CSI Shift-Or secret redaction, and
// Paymos domain catalogs using only the Go standard library.
//
// Paymos (https://paymos.io) is a custodial crypto payment processor with
// unified double-entry merchant balances per asset and self-serve onboarding.
// Paymos accepts 4 stablecoins (USDT, USDC, USD1, DAI; 2 invoice decimal places)
// and gold-backed XAUT (6 invoice decimal places, strictly separate from
// stablecoins) across 13 mainnet deposit networks and 11 withdrawal and
// Payment Channel networks (NEAR and SUI are deposit-only), with invoicing in
// 45 ISO 4217 fiat currencies or supported crypto assets. Incoming transfers
// carry a 1.0% standard processing fee (0.3% on request for high-volume
// merchants) and 0% Paymos withdrawal commission (disclosed network fee only).
//
// Documentation:
//   - Overview: https://paymos.io/docs/overview
//   - Webhooks: https://paymos.io/docs/webhooks
//   - Webhook signature verification: https://paymos.io/docs/webhooks/verify
//   - Supported currencies and networks: https://paymos.io/docs/supported-currencies
//   - Sandbox testing: https://paymos.io/docs/testing
//   - Error codes (RFC 9457): https://paymos.io/docs/errors/codes
package paymos

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// Version is the semantic version of argo-workflows-paymos-plugin.
	Version = "1.0.0"

	// UserAgent is the canonical Paymos client User-Agent prefix.
	UserAgent = "paymos-argo-workflows-plugin/" + Version

	// CanonicalAPIBaseURL is the single shared Paymos Merchant API origin used
	// for both Production (pk_live_* / rk_live_*) and Sandbox (pk_test_* / rk_test_*).
	CanonicalAPIBaseURL = "https://api.paymos.io"

	// APIHost is the canonical Merchant API hostname.
	APIHost = "api.paymos.io"

	// DashboardURL is the Paymos Merchant Dashboard origin.
	DashboardURL = "https://app.paymos.io"

	// CheckoutHost is the primary Paymos Hosted Checkout hostname.
	CheckoutHost = "checkout.paymos.io"

	// ShortCheckoutHost is the short Paymos Hosted Checkout hostname.
	ShortCheckoutHost = "pay.paymos.io"

	// CheckoutInvoicePrefix is the canonical Hosted Checkout URL prefix.
	CheckoutInvoicePrefix = "https://checkout.paymos.io/invoice/"

	// PayInvoicePrefix is the canonical short Hosted Checkout URL prefix.
	PayInvoicePrefix = "https://pay.paymos.io/i/"

	// HomepageURL is the official Paymos homepage URL.
	HomepageURL = "https://paymos.io"

	// DocsOverviewURL is the official Paymos overview documentation URL.
	DocsOverviewURL = "https://paymos.io/docs/overview"

	// DocsWebhooksURL is the official Paymos webhooks documentation URL.
	DocsWebhooksURL = "https://paymos.io/docs/webhooks"

	// DocsWebhookVerifyURL is the official Paymos webhook signature verification guide URL.
	DocsWebhookVerifyURL = "https://paymos.io/docs/webhooks/verify"

	// DocsSupportedCurrenciesURL is the official supported currencies and networks reference URL.
	DocsSupportedCurrenciesURL = "https://paymos.io/docs/supported-currencies"

	// DocsTestingURL is the official Sandbox testing documentation URL.
	DocsTestingURL = "https://paymos.io/docs/testing"

	// DocsErrorCodesURL is the official RFC 9457 error codes reference URL.
	DocsErrorCodesURL = "https://paymos.io/docs/errors/codes"

	// AuthorizationHeader is the canonical HTTP Authorization header name.
	AuthorizationHeader = "Authorization"

	// AuthorizationScheme is the canonical Paymos request signing scheme.
	AuthorizationScheme = "HMAC-SHA256"

	// AuthorizationSchemePrefix is the canonical Authorization value prefix.
	AuthorizationSchemePrefix = "HMAC-SHA256 "

	// RequestTimestampHeader is the canonical Paymos HMAC request timestamp header.
	RequestTimestampHeader = "X-Request-Timestamp"

	// WebhookSignatureHeader is the canonical Paymos webhook signature header.
	WebhookSignatureHeader = "X-Webhook-Signature"

	// DefaultWebhookToleranceSeconds is the default webhook replay window (+/- 300s).
	DefaultWebhookToleranceSeconds = int64(300)

	// MinWebhookToleranceSeconds is the minimum allowed webhook replay window (0 = exact second).
	MinWebhookToleranceSeconds = int64(0)

	// MaxWebhookToleranceSeconds is the maximum allowed webhook replay window (24 hours).
	MaxWebhookToleranceSeconds = int64(86400)

	// MaxUnixTimestamp is the upper bound for canonical 12-digit Unix second timestamps.
	MaxUnixTimestamp = int64(999999999999)

	// MaxWebhookHeaderBytes is the strict maximum byte length of X-Webhook-Signature.
	MaxWebhookHeaderBytes = 4096

	// MaxWebhookSignatures is the strict maximum count of v1= digests in one header.
	MaxWebhookSignatures = 16

	// MaxWebhookPayloadBytes is the strict maximum webhook or RPC payload size (1 MiB).
	MaxWebhookPayloadBytes = int64(1048576)

	// MaxResponseBytes is the strict maximum upstream Paymos API response body size (1 MiB).
	MaxResponseBytes = int64(1048576)

	// MaxJSONDepth is the strict maximum nesting depth of parsed RFC 8259 JSON payloads.
	MaxJSONDepth = 32

	// MaxJSONNumberLen is the strict maximum character length of a JSON numeric token.
	MaxJSONNumberLen = 64

	// MaxURLLength is the upper bound for validated Paymos URLs and API paths.
	MaxURLLength = 2048

	// MaxPercentDecodePasses bounds iterative percent-decoding to prevent DoS/smuggling.
	MaxPercentDecodePasses = 6

	// MaxCancellationReasonUTF16 is the Paymos Merchant API UTF-16 code-unit limit for cancellation reasons.
	MaxCancellationReasonUTF16 = 500
)

// InvoiceStatus enumerates the exact 9 canonical Paymos wire invoice statuses.
type InvoiceStatus string

const (
	InvoiceAwaitingClient   InvoiceStatus = "awaiting_client"
	InvoiceAwaitingPayment  InvoiceStatus = "awaiting_payment"
	InvoiceConfirming       InvoiceStatus = "confirming"
	InvoiceUnderpaidWaiting InvoiceStatus = "underpaid_waiting"
	InvoicePaid             InvoiceStatus = "paid"
	InvoicePaidOver         InvoiceStatus = "paid_over"
	InvoiceUnderpaid        InvoiceStatus = "underpaid"
	InvoiceExpired          InvoiceStatus = "expired"
	InvoiceCancelled        InvoiceStatus = "cancelled"
)

// IsTerminal reports whether s is one of the 5 terminal invoice statuses.
func (s InvoiceStatus) IsTerminal() bool {
	switch s {
	case InvoicePaid, InvoicePaidOver, InvoiceUnderpaid, InvoiceExpired, InvoiceCancelled:
		return true
	default:
		return false
	}
}

// IsSettled reports whether s is a paid terminal status (paid or paid_over).
func (s InvoiceStatus) IsSettled() bool {
	return s == InvoicePaid || s == InvoicePaidOver
}

// Category classifies s as "open", "settled", "failed", or "unknown".
func (s InvoiceStatus) Category() string {
	switch s {
	case InvoiceAwaitingClient, InvoiceAwaitingPayment, InvoiceConfirming, InvoiceUnderpaidWaiting:
		return "open"
	case InvoicePaid, InvoicePaidOver:
		return "settled"
	case InvoiceUnderpaid, InvoiceExpired, InvoiceCancelled:
		return "failed"
	default:
		return "unknown"
	}
}

// InvoiceStatusRank returns the monotonic lifecycle phase rank for s, or -1 if unknown.
// Phases: 0=awaiting_client, 1=awaiting_payment, 2=confirming/underpaid_waiting, 3=terminal.
func InvoiceStatusRank(s InvoiceStatus) int {
	switch s {
	case InvoiceAwaitingClient:
		return 0
	case InvoiceAwaitingPayment:
		return 1
	case InvoiceConfirming, InvoiceUnderpaidWaiting:
		return 2
	case InvoicePaid, InvoicePaidOver, InvoiceUnderpaid, InvoiceExpired, InvoiceCancelled:
		return 3
	default:
		return -1
	}
}

// CanTransitionInvoiceStatus reports whether moving an invoice from -> to is a
// valid monotonic lifecycle transition.
func CanTransitionInvoiceStatus(from, to InvoiceStatus) bool {
	fromRank := InvoiceStatusRank(from)
	toRank := InvoiceStatusRank(to)
	if fromRank < 0 || toRank < 0 {
		return false
	}
	if from == to {
		return true
	}
	if from.IsTerminal() {
		return false
	}
	return toRank >= fromRank
}

// SupportedAsset describes a supported Paymos crypto settlement asset.
type SupportedAsset struct {
	Symbol          string
	Category        string // "stablecoin" or "gold_backed"
	InvoiceDecimals int
	Description     string
}

// SupportedNetwork describes a supported Paymos mainnet blockchain network.
type SupportedNetwork struct {
	Code                   string
	DisplayName            string
	AddressGroup           string
	DepositsEnabled        bool
	WithdrawalsEnabled     bool
	PaymentChannelsEnabled bool
}

var (
	invoiceStatuses = []InvoiceStatus{
		InvoiceAwaitingClient,
		InvoiceAwaitingPayment,
		InvoiceConfirming,
		InvoiceUnderpaidWaiting,
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	terminalInvoiceStatuses = []InvoiceStatus{
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	// Exact closed set of 18 canonical Paymos webhook event types:
	// 9 invoice events + 3 payment channel deposit events + 6 withdrawal events.
	webhookEventTypes = []string{
		// Invoices (9)
		"invoice.awaiting_payment",
		"invoice.confirming",
		"invoice.paid",
		"invoice.paid_over",
		"invoice.underpaid_waiting",
		"invoice.underpaid",
		"invoice.expired",
		"invoice.cancelled",
		"invoice.paid_late",
		// Payment channels (3)
		"payment_channel.deposit.confirming",
		"payment_channel.deposit.confirmed",
		"payment_channel.deposit.reorged",
		// Withdrawals (6)
		"withdrawal.created",
		"withdrawal.processing",
		"withdrawal.completed",
		"withdrawal.failed",
		"withdrawal.cancelled",
		"withdrawal.completion_rewound",
	}

	// 4 supported stablecoins (2 invoice decimal places).
	stablecoins = []string{"USDT", "USDC", "USD1", "DAI"}

	// 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
	goldBackedAssets = []string{"XAUT"}

	cryptoInvoiceDecimals = map[string]int{
		"USDT": 2,
		"USDC": 2,
		"USD1": 2,
		"DAI":  2,
		"XAUT": 6,
	}

	supportedAssets = []SupportedAsset{
		{Symbol: "USDT", Category: "stablecoin", InvoiceDecimals: 2, Description: "Tether USD stablecoin"},
		{Symbol: "USDC", Category: "stablecoin", InvoiceDecimals: 2, Description: "USD Coin stablecoin"},
		{Symbol: "USD1", Category: "stablecoin", InvoiceDecimals: 2, Description: "USD1 stablecoin"},
		{Symbol: "DAI", Category: "stablecoin", InvoiceDecimals: 2, Description: "DAI stablecoin"},
		{Symbol: "XAUT", Category: "gold_backed", InvoiceDecimals: 6, Description: "Tether Gold (gold-backed asset)"},
	}

	// 13 mainnet deposit networks.
	depositNetworks = []string{
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"NEAR",
		"SUI",
		"PLASMA",
	}

	// 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
	withdrawalNetworks = []string{
		"TRC20",
		"ERC20",
		"BEP20",
		"POLYGON",
		"ARBITRUM",
		"OPTIMISM",
		"BASE",
		"TON",
		"AVAX",
		"SOL",
		"PLASMA",
	}

	depositOnlyNetworks = []string{"NEAR", "SUI"}

	supportedNetworks = []SupportedNetwork{
		{Code: "TRC20", DisplayName: "Tron", AddressGroup: "Tron", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "ERC20", DisplayName: "Ethereum", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "BEP20", DisplayName: "BNB Smart Chain", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "POLYGON", DisplayName: "Polygon", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "ARBITRUM", DisplayName: "Arbitrum", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "OPTIMISM", DisplayName: "Optimism", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "BASE", DisplayName: "Base", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "TON", DisplayName: "TON", AddressGroup: "TON", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "AVAX", DisplayName: "Avalanche", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "SOL", DisplayName: "Solana", AddressGroup: "Solana", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "NEAR", DisplayName: "NEAR", AddressGroup: "NEAR", DepositsEnabled: true, WithdrawalsEnabled: false, PaymentChannelsEnabled: false},
		{Code: "SUI", DisplayName: "Sui", AddressGroup: "Sui", DepositsEnabled: true, WithdrawalsEnabled: false, PaymentChannelsEnabled: false},
		{Code: "PLASMA", DisplayName: "Plasma", AddressGroup: "EVM", DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
	}

	networkToWireCode = map[string]string{
		"TRON":      "TRC20",
		"TRC20":     "TRC20",
		"ETH":       "ERC20",
		"ETHEREUM":  "ERC20",
		"ERC20":     "ERC20",
		"BSC":       "BEP20",
		"BEP20":     "BEP20",
		"POLYGON":   "POLYGON",
		"ARBITRUM":  "ARBITRUM",
		"OPTIMISM":  "OPTIMISM",
		"BASE":      "BASE",
		"TON":       "TON",
		"AVALANCHE": "AVAX",
		"AVAX":      "AVAX",
		"SOLANA":    "SOL",
		"SOL":       "SOL",
		"NEAR":      "NEAR",
		"SUI":       "SUI",
		"PLASMA":    "PLASMA",
	}

	// Exact 45 ISO 4217 fiat invoicing currencies mapped to minor-unit precision:
	// 4 zero-decimal (JPY, KRW, VND, CLP), 2 three-decimal (BHD, KWD), 39 two-decimal.
	fiatMinorUnits = map[string]int{
		// Zero-decimal currencies (4)
		"JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
		// Three-decimal currencies (2)
		"BHD": 3, "KWD": 3,
		// Two-decimal currencies (39)
		"USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2,
		"AUD": 2, "NZD": 2, "PLN": 2, "CZK": 2, "DKK": 2,
		"SEK": 2, "NOK": 2, "HUF": 2, "RUB": 2, "UAH": 2,
		"GEL": 2, "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2,
		"MYR": 2, "PHP": 2, "THB": 2, "PKR": 2, "SGD": 2,
		"BRL": 2, "MXN": 2, "ARS": 2, "TRY": 2, "AED": 2,
		"ILS": 2, "NGN": 2, "ZAR": 2, "BDT": 2, "BMD": 2,
		"LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
	}

	fiatCurrenciesOrdered = []string{
		"JPY", "KRW", "VND", "CLP",
		"BHD", "KWD",
		"USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
		"PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
		"RUB", "UAH", "GEL",
		"CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
		"BRL", "MXN", "ARS",
		"TRY", "AED", "ILS", "NGN", "ZAR",
		"BDT", "BMD", "LKR", "MMK", "SAR", "TWD",
	}

	invoiceStatusSet         = toInvoiceStatusSet(invoiceStatuses)
	terminalInvoiceStatusSet = toInvoiceStatusSet(terminalInvoiceStatuses)
	webhookEventTypeSet      = toStringSet(webhookEventTypes)
	stablecoinSet            = toStringSet(stablecoins)
	goldBackedSet            = toStringSet(goldBackedAssets)
	withdrawalNetworkSet     = toStringSet(withdrawalNetworks)
	depositOnlyNetworkSet    = toStringSet(depositOnlyNetworks)
)

func toStringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toInvoiceStatusSet(items []InvoiceStatus) map[InvoiceStatus]struct{} {
	out := make(map[InvoiceStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

// InvoiceStatuses returns a copy of all 9 canonical Paymos invoice statuses.
func InvoiceStatuses() []InvoiceStatus { return slices.Clone(invoiceStatuses) }

// TerminalInvoiceStatuses returns a copy of the 5 terminal invoice statuses.
func TerminalInvoiceStatuses() []InvoiceStatus { return slices.Clone(terminalInvoiceStatuses) }

// IsInvoiceStatus reports whether s is one of the 9 canonical Paymos invoice statuses.
func IsInvoiceStatus(s string) bool {
	_, ok := invoiceStatusSet[InvoiceStatus(s)]
	return ok
}

// ParseInvoiceStatus parses a canonical wire invoice status string without surrounding whitespace.
func ParseInvoiceStatus(s string) (InvoiceStatus, bool) {
	if s == "" || ContainsControlChar(s) || strings.TrimSpace(s) != s {
		return "", false
	}
	if IsInvoiceStatus(s) {
		return InvoiceStatus(s), true
	}
	return "", false
}

// IsTerminalInvoiceStatus reports whether s is a terminal invoice status.
func IsTerminalInvoiceStatus(s string) bool {
	_, ok := terminalInvoiceStatusSet[InvoiceStatus(s)]
	return ok
}

// WebhookEventTypes returns a copy of all 18 canonical Paymos webhook event types.
func WebhookEventTypes() []string { return slices.Clone(webhookEventTypes) }

// IsWebhookEventType reports whether s is one of the 18 canonical Paymos webhook event types.
func IsWebhookEventType(s string) bool {
	_, ok := webhookEventTypeSet[s]
	return ok
}

// Stablecoins returns a copy of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI).
func Stablecoins() []string { return slices.Clone(stablecoins) }

// GoldBackedAssets returns a copy of Paymos gold-backed assets (XAUT).
func GoldBackedAssets() []string { return slices.Clone(goldBackedAssets) }

// CryptoCurrencies returns a copy of all 5 supported crypto settlement assets
// (4 stablecoins and gold-backed XAUT).
func CryptoCurrencies() []string {
	out := make([]string, 0, len(stablecoins)+len(goldBackedAssets))
	out = append(out, stablecoins...)
	out = append(out, goldBackedAssets...)
	return out
}

// SupportedAssets returns a copy of all 5 crypto asset descriptors.
func SupportedAssets() []SupportedAsset { return slices.Clone(supportedAssets) }

// IsStablecoin reports whether code is one of the 4 Paymos stablecoins (never XAUT).
func IsStablecoin(code string) bool {
	_, ok := stablecoinSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsGoldBackedAsset reports whether code is gold-backed XAUT.
func IsGoldBackedAsset(code string) bool {
	_, ok := goldBackedSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsCryptoCurrency reports whether code is one of the 5 supported Paymos crypto assets.
func IsCryptoCurrency(code string) bool {
	_, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// CryptoInvoiceDecimals returns the invoice decimal precision for a Paymos crypto asset
// (2 for USDT/USDC/USD1/DAI; 6 for gold-backed XAUT).
func CryptoInvoiceDecimals(code string) (int, bool) {
	dec, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// AssetKind classifies currency as "stablecoin", "gold_backed", "fiat", or "unknown".
func AssetKind(currency string) string {
	switch {
	case IsStablecoin(currency):
		return "stablecoin"
	case IsGoldBackedAsset(currency):
		return "gold_backed"
	case IsFiatCurrency(currency):
		return "fiat"
	default:
		return "unknown"
	}
}

// DepositNetworks returns a copy of all 13 mainnet Paymos deposit networks.
func DepositNetworks() []string { return slices.Clone(depositNetworks) }

// WithdrawalNetworks returns a copy of all 11 mainnet Paymos withdrawal networks
// (NEAR and SUI are deposit-only).
func WithdrawalNetworks() []string { return slices.Clone(withdrawalNetworks) }

// PaymentChannelNetworks returns a copy of all 11 mainnet Payment Channel networks.
func PaymentChannelNetworks() []string { return slices.Clone(withdrawalNetworks) }

// DepositOnlyNetworks returns a copy of the 2 deposit-only networks (NEAR, SUI).
func DepositOnlyNetworks() []string { return slices.Clone(depositOnlyNetworks) }

// SupportedNetworks returns a copy of all 13 mainnet network descriptors.
func SupportedNetworks() []SupportedNetwork { return slices.Clone(supportedNetworks) }

// ToWireNetwork resolves a Paymos network name or wire code to its canonical API wire code.
func ToWireNetwork(network string) (string, error) {
	if network == "" || ContainsControlChar(network) || strings.TrimSpace(network) != network {
		return "", errors.New("network must be a canonical Paymos network code without whitespace or controls")
	}
	wire, ok := networkToWireCode[strings.ToUpper(network)]
	if !ok {
		return "", fmt.Errorf("unsupported Paymos network: %q", SanitizeForDisplay(network))
	}
	return wire, nil
}

// ValidatePaymentChannelNetwork resolves network to its canonical API wire code and
// enforces the 11 Payment Channel networks (rejecting deposit-only NEAR and SUI).
func ValidatePaymentChannelNetwork(network string) (string, error) {
	wire, err := ToWireNetwork(network)
	if err != nil {
		return "", err
	}
	if IsDepositOnlyNetwork(wire) {
		return "", fmt.Errorf("network %s is deposit-only and does not support Payment Channels or withdrawals", wire)
	}
	if !IsPaymentChannelNetwork(wire) {
		return "", fmt.Errorf("network %s does not support Payment Channels", wire)
	}
	return wire, nil
}

// ValidateWithdrawalNetwork resolves network to its canonical API wire code and
// enforces the 11 withdrawal networks (rejecting deposit-only NEAR and SUI).
func ValidateWithdrawalNetwork(network string) (string, error) {
	wire, err := ToWireNetwork(network)
	if err != nil {
		return "", err
	}
	if IsDepositOnlyNetwork(wire) {
		return "", fmt.Errorf("network %s is deposit-only and does not support withdrawals or refunds", wire)
	}
	if !IsWithdrawalNetwork(wire) {
		return "", fmt.Errorf("network %s does not support withdrawals or refunds", wire)
	}
	return wire, nil
}

// IsDepositNetwork reports whether network is one of the 13 mainnet deposit networks.
func IsDepositNetwork(network string) bool {
	_, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	return ok
}

// IsWithdrawalNetwork reports whether network is one of the 11 mainnet withdrawal networks.
func IsWithdrawalNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, allowed := withdrawalNetworkSet[wire]
	return allowed
}

// IsPaymentChannelNetwork reports whether network is one of the 11 Payment Channel networks.
func IsPaymentChannelNetwork(network string) bool {
	return IsWithdrawalNetwork(network)
}

// IsDepositOnlyNetwork reports whether network is deposit-only (NEAR or SUI).
func IsDepositOnlyNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, depositOnly := depositOnlyNetworkSet[wire]
	return depositOnly
}

// FiatCurrencies returns a copy of all 45 supported ISO 4217 fiat currency codes.
func FiatCurrencies() []string { return slices.Clone(fiatCurrenciesOrdered) }

// FiatMinorUnitsMap returns a defensive copy of all 45 supported ISO 4217 fiat
// currencies and their exact minor-unit decimal places.
func FiatMinorUnitsMap() map[string]int {
	out := make(map[string]int, len(fiatMinorUnits))
	for k, v := range fiatMinorUnits {
		out[k] = v
	}
	return out
}

// FiatMinorUnits returns the ISO 4217 minor-unit decimal precision for a Paymos fiat currency.
func FiatMinorUnits(code string) (int, bool) {
	dec, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// IsFiatCurrency reports whether code is one of the 45 supported ISO 4217 fiat currencies.
func IsFiatCurrency(code string) bool {
	_, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsSupportedCurrency reports whether code is one of the 50 Paymos invoicing currencies
// (4 stablecoins + gold-backed XAUT + 45 ISO 4217 fiat currencies).
func IsSupportedCurrency(code string) bool {
	return IsCryptoCurrency(code) || IsFiatCurrency(code)
}

// CurrencyMinorUnits returns the exact invoice decimal places for any supported crypto or fiat code.
func CurrencyMinorUnits(code string) (int, bool) {
	if dec, ok := CryptoInvoiceDecimals(code); ok {
		return dec, true
	}
	return FiatMinorUnits(code)
}

// ValidateCurrency validates and normalizes one of the 50 supported Paymos invoicing currencies
// (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiat currencies).
func ValidateCurrency(code string) (string, int, error) {
	if code == "" || ContainsControlChar(code) || strings.TrimSpace(code) != code {
		return "", 0, errors.New("currency must be a canonical currency code without whitespace or controls")
	}
	upper := strings.ToUpper(code)
	dec, ok := CurrencyMinorUnits(upper)
	if !ok {
		return "", 0, fmt.Errorf("unsupported Paymos currency: %q", SanitizeForDisplay(code))
	}
	return upper, dec, nil
}

// ValidateCryptoCurrency validates and normalizes one of the 5 supported Paymos crypto assets
// (4 stablecoins: USDT, USDC, USD1, DAI; 1 gold-backed asset: XAUT).
func ValidateCryptoCurrency(code string) (string, int, error) {
	if code == "" || ContainsControlChar(code) || strings.TrimSpace(code) != code {
		return "", 0, errors.New("currency must be a canonical crypto asset symbol without whitespace or controls")
	}
	upper := strings.ToUpper(code)
	dec, ok := CryptoInvoiceDecimals(upper)
	if !ok {
		return "", 0, fmt.Errorf("unsupported Paymos crypto asset: %q", SanitizeForDisplay(code))
	}
	return upper, dec, nil
}

// ValidateAmountForCurrency validates a canonical positive decimal string amount
// against the exact invoice minor-unit precision of currency (0, 2, 3, or 6 dp).
func ValidateAmountForCurrency(amount, currency string) (string, string, error) {
	normCurrency, maxDecimals, err := ValidateCurrency(currency)
	if err != nil {
		return "", "", err
	}
	if err := validateCanonicalDecimal(amount, 18, maxDecimals, false); err != nil {
		return "", "", fmt.Errorf("currency %s: %w", normCurrency, err)
	}
	return amount, normCurrency, nil
}

// ValidateProductUnitAmount validates a canonical non-negative decimal string
// unit_amount for an invoice product line item (supports "0" / "0.00", up to
// 20 integer digits and 18 fractional digits per CreateInvoiceProductRequest).
func ValidateProductUnitAmount(amount string) (string, error) {
	if err := validateCanonicalDecimal(amount, 20, 18, true); err != nil {
		return "", err
	}
	return amount, nil
}

func validateCanonicalDecimal(amount string, maxIntDigits, maxFracDigits int, allowZero bool) error {
	if amount == "" || len(amount) > maxIntDigits+maxFracDigits+1 || ContainsControlChar(amount) || strings.TrimSpace(amount) != amount {
		return errors.New("amount must be a canonical decimal string")
	}
	dotIdx := -1
	for i := 0; i < len(amount); i++ {
		c := amount[i]
		if c == '.' {
			if dotIdx >= 0 {
				return errors.New("amount must contain at most one decimal point")
			}
			dotIdx = i
			continue
		}
		if c < '0' || c > '9' {
			return errors.New("amount must contain only ASCII digits and an optional decimal point")
		}
	}
	intPart := amount
	fracPart := ""
	if dotIdx >= 0 {
		intPart = amount[:dotIdx]
		fracPart = amount[dotIdx+1:]
		if intPart == "" || fracPart == "" {
			return errors.New("amount must have digits on both sides of the decimal point")
		}
		if maxFracDigits == 0 {
			return errors.New("currency has 0 decimal places and does not allow fractional amounts")
		}
		if len(fracPart) > maxFracDigits {
			return fmt.Errorf("allows at most %d decimal places", maxFracDigits)
		}
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return errors.New("amount must not have leading zeros")
	}
	if len(intPart) > maxIntDigits {
		return errors.New("amount integer part exceeds maximum supported length")
	}
	if !allowZero {
		hasNonZero := false
		for i := 0; i < len(amount); i++ {
			if amount[i] >= '1' && amount[i] <= '9' {
				hasNonZero = true
				break
			}
		}
		if !hasNonZero {
			return errors.New("amount must be strictly greater than zero")
		}
	}
	return nil
}

// UTF16Len returns the exact UTF-16 code-unit length of s (BMP runes = 1, astral runes = 2).
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// ValidateCancellationReason validates a Paymos invoice cancellation reason:
// required, non-empty after trim, valid UTF-8, no disallowed control chars,
// no Paymos credentials, and <= 500 UTF-16 code units.
func ValidateCancellationReason(reason string) (string, error) {
	if !utf8.ValidString(reason) || ContainsControlChar(reason) {
		return "", errors.New("reason must be valid UTF-8 without control characters")
	}
	if strings.TrimSpace(reason) == "" {
		return "", errors.New("reason is required and must not be empty")
	}
	if UTF16Len(reason) > MaxCancellationReasonUTF16 {
		return "", fmt.Errorf("reason must not exceed %d UTF-16 code units", MaxCancellationReasonUTF16)
	}
	if ContainsAnchoredSecretPrefix(reason) || RedactSecrets(reason) != reason {
		return "", errors.New("reason must not contain Paymos credentials")
	}
	return reason, nil
}

// ValidateClientID validates an optional Paymos invoice client_id (1..200 UTF-8 bytes, no controls/credentials).
func ValidateClientID(id string) (string, error) {
	if id == "" || len(id) > 200 || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return "", errors.New("client_id must be 1..200 valid UTF-8 bytes without leading/trailing whitespace or controls")
	}
	if ContainsAnchoredSecretPrefix(id) || RedactSecrets(id) != id {
		return "", errors.New("client_id must not contain Paymos credentials")
	}
	return id, nil
}

func validatePrefixedResourceID(id, prefix, label string) (string, error) {
	if len(id) <= len(prefix) || len(id) > 128 || !strings.HasPrefix(id, prefix) {
		return "", fmt.Errorf("%s must start with %q and be <= 128 ASCII [A-Za-z0-9_-] characters", label, prefix)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("%s must contain only ASCII [A-Za-z0-9_-] characters", label)
		}
	}
	if ContainsAnchoredSecretPrefix(id) || RedactSecrets(id) != id {
		return "", fmt.Errorf("%s must not contain Paymos credential prefixes", label)
	}
	return id, nil
}

// ValidateProjectID strictly validates a Paymos project identifier (prj_*).
func ValidateProjectID(id string) (string, error) {
	return validatePrefixedResourceID(id, "prj_", "project_id")
}

// ValidateInvoiceID strictly validates a Paymos invoice identifier (inv_*).
func ValidateInvoiceID(id string) (string, error) {
	return validatePrefixedResourceID(id, "inv_", "invoice_id")
}

// ValidateExternalOrderID validates an invoice/channel external identifier
// (1..128 bytes, no controls, cannot start with wgt_ or contain Paymos credentials).
func ValidateExternalOrderID(id string) (string, error) {
	if id == "" || len(id) > 128 || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return "", errors.New("external_order_id must be 1..128 valid UTF-8 bytes without leading/trailing whitespace or controls")
	}
	if startsWithASCIICIString(id, 0, "wgt_") {
		return "", errors.New("external_order_id must not start with widget prefix wgt_")
	}
	if ContainsAnchoredSecretPrefix(id) || RedactSecrets(id) != id {
		return "", errors.New("external_order_id must not contain Paymos credentials")
	}
	return id, nil
}

// ValidateRefundExternalOrderID validates a refund external_order_id per Paymos
// Merchant API v1 (1..200 valid UTF-8 bytes, trimmed, no controls or credentials;
// unlike invoice external_order_id, refund identifiers do not reserve the wgt_ prefix).
func ValidateRefundExternalOrderID(id string) (string, error) {
	if id == "" || len(id) > 200 || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return "", errors.New("external_order_id must be 1..200 valid UTF-8 bytes without leading/trailing whitespace or controls")
	}
	checkTarget := id
	if startsWithASCIICIString(id, 0, "wgt_") {
		// Allow wgt_-prefixed refund external_order_id while still rejecting embedded credentials.
		checkTarget = id[4:]
	}
	if checkTarget != "" && (ContainsAnchoredSecretPrefix(checkTarget) || RedactSecrets(checkTarget) != checkTarget) {
		return "", errors.New("external_order_id must not contain Paymos credentials")
	}
	return id, nil
}

// BuildCheckoutURL constructs a canonical allowlisted Paymos Hosted Checkout URL.
func BuildCheckoutURL(invoiceID string, short bool) (string, error) {
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return "", err
	}
	if short {
		return PayInvoicePrefix + cleanID, nil
	}
	return CheckoutInvoicePrefix + cleanID, nil
}

// ValidateCheckoutURL strictly validates a Paymos Hosted Checkout URL against:
//   - https://checkout.paymos.io/invoice/{id}
//   - https://pay.paymos.io/i/{id}
func ValidateCheckoutURL(raw string) (string, error) {
	u, _, err := parseValidatedCheckoutURL(raw)
	return u, err
}

// ValidateCheckoutURLForInvoice strictly validates a Paymos Hosted Checkout URL
// and binds its trailing invoice segment to expectedInvoiceID.
func ValidateCheckoutURLForInvoice(raw, expectedInvoiceID string) (string, error) {
	cleanID, err := ValidateInvoiceID(expectedInvoiceID)
	if err != nil {
		return "", err
	}
	u, urlID, err := parseValidatedCheckoutURL(raw)
	if err != nil {
		return "", err
	}
	if urlID != cleanID {
		return "", errors.New("hosted_checkout_url invoice_id does not match the invoice")
	}
	return u, nil
}

func parseValidatedCheckoutURL(raw string) (string, string, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return "", "", errors.New("checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}")
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return "", "", errors.New("checkout URL must contain printable ASCII without whitespace or control characters")
	}
	if strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") {
		return "", "", errors.New("checkout URL contains disallowed characters")
	}

	var host, id string
	switch {
	case strings.HasPrefix(raw, CheckoutInvoicePrefix):
		host = CheckoutHost
		id = strings.TrimPrefix(raw, CheckoutInvoicePrefix)
	case strings.HasPrefix(raw, PayInvoicePrefix):
		host = ShortCheckoutHost
		id = strings.TrimPrefix(raw, PayInvoicePrefix)
	default:
		return "", "", errors.New("checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}")
	}

	cleanID, err := ValidateInvoiceID(id)
	if err != nil {
		return "", "", err
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host != host ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", errors.New("checkout URL failed structural verification")
	}
	return raw, cleanID, nil
}

// IsValidCheckoutURL reports whether raw passes strict Hosted Checkout allowlist validation.
func IsValidCheckoutURL(raw string) bool {
	_, err := ValidateCheckoutURL(raw)
	return err == nil
}
