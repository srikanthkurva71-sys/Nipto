import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/screens/auth_screen.dart';

void main() {
  testWidgets('primary sign-in action opens the native credential form', (
    tester,
  ) async {
    await tester.pumpWidget(const MaterialApp(home: AuthScreen()));

    await tester.tap(find.text('Sign in with Nipto ID'));
    await tester.pumpAndSettle();

    expect(find.text('Sign in to Nipto'), findsOneWidget);
    expect(find.text('Nipto ID'), findsOneWidget);
    expect(find.text('Password'), findsOneWidget);
  });

  testWidgets('primary registration action opens the native account form', (
    tester,
  ) async {
    await tester.pumpWidget(const MaterialApp(home: AuthScreen()));

    await tester.tap(find.text('Create Nipto account').first);
    await tester.pumpAndSettle();

    expect(find.text('Create your Nipto account'), findsOneWidget);
    expect(find.text('Display name'), findsOneWidget);
    expect(find.text('Nipto ID'), findsOneWidget);
  });

  testWidgets('sign-in screen links the hosted privacy policy', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: AuthScreen()));

    // The link must exist before account creation so it is reachable without
    // signing in. Tapping it must not throw even when no Supabase client is
    // configured in a widget test.
    final link = find.widgetWithText(TextButton, 'Privacy policy');
    expect(link, findsOneWidget);
    await tester.ensureVisible(link);
    await tester.pump();
    await tester.tap(link);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('Your Nipto account. Your identity.'), findsOneWidget);
  });
}
