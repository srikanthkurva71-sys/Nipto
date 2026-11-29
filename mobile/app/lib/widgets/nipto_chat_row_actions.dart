import 'package:flutter/material.dart';

import '../theme/nipto_theme.dart';

/// Compact trailing controls for a conversation row.
class NiptoChatRowActions extends StatelessWidget {
  const NiptoChatRowActions({
    super.key,
    required this.isDirect,
    required this.callTooltip,
    required this.timeLabel,
    this.onCall,
  });

  final bool isDirect;
  final String callTooltip;
  final String timeLabel;
  final VoidCallback? onCall;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (isDirect)
          IconButton(
            tooltip: callTooltip,
            onPressed: onCall,
            icon: const Icon(
              Icons.call_outlined,
              size: 20,
              color: NiptoColors.violet,
            ),
          ),
        Text(
          timeLabel,
          style: const TextStyle(color: NiptoColors.muted, fontSize: 11),
        ),
      ],
    );
  }
}
