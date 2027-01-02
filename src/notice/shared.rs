//! Platform-neutral notice geometry and presentation phases.
//! Both the Win32 and AppKit renderers consume these values so that a card's
//! size, placement and close/visibility semantics stay identical across hosts.
pub(crate) const WIDTH: i32 = 400;
pub(crate) const HEIGHT: i32 = 194;
pub(crate) const TEXT_WIDTH: i32 = 370;
pub(crate) const TEXT_HEIGHT: i32 = 44;
pub(crate) const MARGIN: i32 = 18;
pub(crate) const DETAIL_HINT: &str =
    "请在原应用检查输入、历史、附件与工具结果。关闭提示不会发送内容。";
pub(crate) const DETAIL_LABEL: &str = "查看原因";
pub(crate) const CLOSE_LABEL: &str = "知道了";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    #[cfg(windows)]
    Preparing,
    Visible,
    #[cfg(windows)]
    Closing,
    Acknowledged,
    Lost,
}

/// Resolve a card's visibility from the renderer's own observation and phase.
/// Only an explicit acknowledgement counts as dismissed; an unexpected hide
/// leaves the card pending for the authenticated inbox.
#[cfg(any(windows, test))]
pub(crate) fn observed_visibility(exists: bool, visible: bool, phase: Phase) -> Option<bool> {
    match (exists, visible, phase) {
        (true, true, Phase::Visible) => Some(true),
        (true, false, Phase::Acknowledged) => Some(false),
        _ => None,
    }
}

/// Place a card at the bottom-right corner of the given work area.
#[cfg(any(windows, test))]
pub(crate) fn card_position(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    height: i32,
) -> Option<(i32, i32)> {
    let x = right.checked_sub(WIDTH)?.checked_sub(MARGIN)?;
    let y = bottom.checked_sub(height)?.checked_sub(MARGIN)?;
    (x >= left && y >= top).then_some((x, y))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_acknowledged_hidden_card_is_dismissed() {
        assert_eq!(observed_visibility(true, true, Phase::Visible), Some(true));
        assert_eq!(
            observed_visibility(true, false, Phase::Acknowledged),
            Some(false)
        );
        assert_eq!(observed_visibility(true, false, Phase::Lost), None);
        assert_eq!(observed_visibility(false, true, Phase::Visible), None);
    }
    #[test]
    fn card_stays_inside_the_work_area() {
        assert_eq!(card_position(0, 0, 1440, 900, HEIGHT), Some((1022, 688)));
        assert_eq!(card_position(0, 0, 300, 200, HEIGHT), None);
    }
}
