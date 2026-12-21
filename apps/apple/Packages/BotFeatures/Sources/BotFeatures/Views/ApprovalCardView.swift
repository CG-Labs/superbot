#if canImport(SwiftUI)
import BotAuth
import BotDesign
import BotSync
import SwiftUI

/// One card as a reviewer sees it: its title and every term exactly as botd fixed them, what
/// stands in the way of deciding, and Approve and Deny, which work only when nothing does.
public struct ApprovalCardView: View {
    private let presentation: CardPresentation
    private let decide: (ReviewOption) -> Void
    @Environment(\.updateChannel) private var updateChannel

    public init(_ presentation: CardPresentation, decide: @escaping (ReviewOption) -> Void) {
        self.presentation = presentation
        self.decide = decide
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Tokens.Space.md) {
            Text(card.shownTitle)
                .font(.headline)
                .textSelection(.enabled)
            terms
            notice
            if card.isOpen {
                buttons
            }
        }
        .padding(Tokens.Space.lg)
        .background(Color.botSurface, in: RoundedRectangle(cornerRadius: Tokens.Radius.md, style: .continuous))
        .accessibilityElement(children: .contain)
    }

    private var card: ReviewCard { presentation.card }

    /// Every term, in order, never truncated.
    private var terms: some View {
        Grid(alignment: .topLeading, horizontalSpacing: Tokens.Space.md, verticalSpacing: Tokens.Space.sm) {
            ForEach(Array(card.terms.enumerated()), id: \.offset) { _, term in
                GridRow {
                    Text(term.shownLabel)
                        .foregroundStyle(Color.botTextMuted)
                    Text(term.shownValue)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                .font(.body)
                .accessibilityElement(children: .combine)
            }
        }
    }

    @ViewBuilder private var notice: some View {
        if case .updateRequired(let update) = presentation.status {
            UpdateGuidanceView(UpdateGuidance(update, channel: updateChannel))
        } else if let notice = presentation.notice {
            NoticeBanner(notice.title, message: notice.message, systemImage: systemImage)
        }
    }

    private var systemImage: String {
        switch presentation.status {
        case .resolved: "checkmark.seal"
        case .deciding, .unconfirmed, .changed: "clock"
        case .locked: "lock"
        case .notLive: "wifi.slash"
        case .expired: "hourglass"
        case .ready, .blocked, .updateRequired, .failed: "exclamationmark.triangle"
        }
    }

    private var buttons: some View {
        HStack(spacing: Tokens.Space.sm) {
            ForEach(card.options) { option in
                Button {
                    decide(option)
                } label: {
                    VStack(spacing: Tokens.Space.xxs) {
                        Text(option.title)
                        if let detail = option.detail {
                            Text(detail).font(.caption)
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .tint(option.effect == .deny ? .red : Color.botAccent)
                .disabled(!presentation.canDecide)
                .accessibilityHint(option.detail ?? "")
            }
        }
    }
}

/// One window's cards on a partition.
public struct ReviewListView: View {
    private let model: ReviewModel

    public init(model: ReviewModel) {
        self.model = model
    }

    public var body: some View {
        ScrollView {
            LazyVStack(spacing: Tokens.Space.lg) {
                ForEach(model.cards, id: \.card.id) { presentation in
                    ApprovalCardView(presentation) { option in
                        Task { await model.decide(option.id, on: presentation.card) }
                    }
                }
            }
            .padding(Tokens.Space.lg)
        }
        .overlay {
            if model.cards.isEmpty {
                ContentUnavailableView {
                    Label("Nothing to review", systemImage: "checkmark.seal")
                } description: {
                    Text("Cards that need your decision appear here, the same on every device.")
                }
            }
        }
        .navigationTitle("Review")
    }
}

#Preview("Ready") {
    ApprovalCardView(.present(ReviewSamples.approval(), decision: nil, phase: ReviewSamples.live, lock: .unlocked, now: Date())) { _ in }
        .padding()
}

#Preview("Decided elsewhere") {
    ApprovalCardView(.present(
        ReviewSamples.closed(.approved, by: .account), decision: nil, phase: ReviewSamples.live, lock: .unlocked, now: Date()
    )) { _ in }
        .padding()
}

#Preview("Locked") {
    ApprovalCardView(.present(ReviewSamples.approval(), decision: nil, phase: ReviewSamples.live, lock: .locked, now: Date())) { _ in }
        .padding()
}

#Preview("Offline") {
    ApprovalCardView(.present(ReviewSamples.approval(), decision: nil, phase: .disconnected, lock: .unlocked, now: Date())) { _ in }
        .padding()
}

#Preview("Blocked") {
    ApprovalCardView(.present(
        ReviewSamples.approval(terms: [("To", "finance\u{202E}moc.elpmaxe@")]), decision: nil, phase: ReviewSamples.live,
        lock: .unlocked, now: Date()
    )) { _ in }
        .padding()
}
#endif
