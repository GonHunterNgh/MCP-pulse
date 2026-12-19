import SwiftUI

/// Native SwiftUI wrapping flow layout (macOS 14+) for status pills, reason badges,
/// and drift heuristic tags so dense metadata rows never clip horizontally on 845–960pt windows.
public struct BadgeFlowLayout: Layout {
    public var horizontalSpacing: CGFloat
    public var verticalSpacing: CGFloat

    public init(horizontalSpacing: CGFloat = 6, verticalSpacing: CGFloat = 5) {
        self.horizontalSpacing = horizontalSpacing
        self.verticalSpacing = verticalSpacing
    }

    private struct RowItem {
        let index: Int
        let size: CGSize
    }

    private struct LayoutResult {
        let size: CGSize
        let rows: [[RowItem]]
        let rowHeights: [CGFloat]
    }

    public func sizeThatFits(
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) -> CGSize {
        arrange(proposalWidth: proposal.width, subviews: subviews).size
    }

    public func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        let layout = arrange(proposalWidth: bounds.width, subviews: subviews)
        var y = bounds.minY

        for (rowIndex, row) in layout.rows.enumerated() {
            let rowHeight = layout.rowHeights[rowIndex]
            var x = bounds.minX
            for item in row {
                let yOffset = (rowHeight - item.size.height) / 2.0
                subviews[item.index].place(
                    at: CGPoint(x: x, y: y + yOffset),
                    anchor: .topLeading,
                    proposal: ProposedViewSize(item.size)
                )
                x += item.size.width + horizontalSpacing
            }
            y += rowHeight + verticalSpacing
        }
    }

    private func arrange(proposalWidth: CGFloat?, subviews: Subviews) -> LayoutResult {
        guard !subviews.isEmpty else {
            return LayoutResult(size: .zero, rows: [], rowHeights: [])
        }
        // When NSHostingView probes `ProposedViewSize.zero` (`proposalWidth == 0`) to compute
        // `window.contentMinSize`, report a single-row minimum height instead of stacking every
        // badge vertically into a multi-row column.
        if let pw = proposalWidth, pw <= 0 {
            let singleRowMinHeight = subviews
                .map { $0.sizeThatFits(.unspecified).height }
                .max() ?? 0
            return LayoutResult(
                size: CGSize(width: 0, height: singleRowMinHeight),
                rows: [],
                rowHeights: []
            )
        }

        let maxWidth: CGFloat = proposalWidth ?? .infinity
        var rows: [[RowItem]] = []
        var rowHeights: [CGFloat] = []
        var currentRow: [RowItem] = []
        var currentRowWidth: CGFloat = 0
        var currentRowHeight: CGFloat = 0
        var maxUsedWidth: CGFloat = 0

        for index in subviews.indices {
            let unconstrained = subviews[index].sizeThatFits(.unspecified)
            let itemSize: CGSize
            if maxWidth.isFinite && maxWidth > 0 && unconstrained.width > maxWidth {
                itemSize = subviews[index].sizeThatFits(ProposedViewSize(width: maxWidth, height: nil))
            } else {
                itemSize = unconstrained
            }

            let candidateWidth = currentRow.isEmpty
                ? itemSize.width
                : (currentRowWidth + horizontalSpacing + itemSize.width)

            if !currentRow.isEmpty && candidateWidth > maxWidth {
                rows.append(currentRow)
                rowHeights.append(currentRowHeight)
                maxUsedWidth = max(maxUsedWidth, currentRowWidth)

                currentRow = [RowItem(index: index, size: itemSize)]
                currentRowWidth = itemSize.width
                currentRowHeight = itemSize.height
            } else {
                currentRow.append(RowItem(index: index, size: itemSize))
                currentRowWidth = candidateWidth
                currentRowHeight = max(currentRowHeight, itemSize.height)
            }
        }

        if !currentRow.isEmpty {
            rows.append(currentRow)
            rowHeights.append(currentRowHeight)
            maxUsedWidth = max(maxUsedWidth, currentRowWidth)
        }

        let totalHeight = rowHeights.reduce(0, +)
            + CGFloat(max(0, rowHeights.count - 1)) * verticalSpacing
        let resolvedWidth = maxWidth.isFinite ? min(maxWidth, maxUsedWidth) : maxUsedWidth

        return LayoutResult(
            size: CGSize(width: resolvedWidth, height: totalHeight),
            rows: rows,
            rowHeights: rowHeights
        )
    }
}
