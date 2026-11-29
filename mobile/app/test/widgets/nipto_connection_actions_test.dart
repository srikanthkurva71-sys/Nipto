import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/widgets/nipto_connection_actions.dart';

void main() {
  Widget buildWidget({
    bool busy = false,
    bool isFollowers = true,
    required List<String> calls,
  }) {
    return MaterialApp(
      home: Scaffold(
        body: NiptoConnectionActions(
          handle: 'ada',
          busy: busy,
          onMessage: () => calls.add('message'),
          onCall: () => calls.add('call'),
          onUnfollow: isFollowers ? null : () => calls.add('unfollow'),
        ),
      ),
    );
  }

  testWidgets('accepted connections expose distinct message and call actions', (
    tester,
  ) async {
    final calls = <String>[];
    await tester.pumpWidget(buildWidget(calls: calls));

    expect(find.byTooltip('Message @ada'), findsOneWidget);
    expect(find.byTooltip('Call @ada'), findsOneWidget);

    await tester.tap(find.byTooltip('Message @ada'));
    await tester.pump();
    await tester.tap(find.byTooltip('Call @ada'));
    await tester.pump();

    expect(calls, ['message', 'call']);
  });

  testWidgets('actions are disabled while a chat call is opening', (
    tester,
  ) async {
    final calls = <String>[];
    await tester.pumpWidget(buildWidget(busy: true, calls: calls));

    final buttons = tester.widgetList<IconButton>(
      find.descendant(
        of: find.byType(NiptoConnectionActions),
        matching: find.byType(IconButton),
      ),
    );
    expect(buttons.length, 2);
    expect(buttons.first.onPressed, isNull);
    expect(buttons.last.onPressed, isNull);
    expect(calls, isEmpty);
  });

  testWidgets('followers rows hide the unfollow control', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: NiptoConnectionActions(
            handle: 'ada',
            busy: false,
            onMessage: () {},
            onCall: () {},
          ),
        ),
      ),
    );

    expect(find.text('Following'), findsNothing);
  });

  testWidgets('following rows expose the unfollow control', (tester) async {
    final calls = <String>[];
    await tester.pumpWidget(buildWidget(isFollowers: false, calls: calls));

    expect(find.text('Following'), findsOneWidget);
    await tester.tap(find.text('Following'));
    await tester.pump();
    expect(calls, ['unfollow']);
  });
}
