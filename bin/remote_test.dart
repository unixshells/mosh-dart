import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:mosh_dart/mosh_pb.dart';
import 'package:mosh_dart/mosh_transport.dart';
import 'package:mosh_dart/ocb.dart';

/// Quick test: connect to a remote mosh-server and dump everything.
/// Usage: dart test/remote_test.dart <host> <port> <base64key>
void main(List<String> args) async {
  if (args.length != 3) {
    print('Usage: dart test/remote_test.dart <host> <port> <base64key>');
    exit(1);
  }

  final host = args[0];
  final port = int.parse(args[1]);
  var keyStr = args[2];
  while (keyStr.length % 4 != 0) keyStr += '=';
  final key = base64Decode(keyStr);

  final socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
  final ocb = AesOcb(key);
  final transport = MoshTransport.client(ocb);

  final addresses = await InternetAddress.lookup(host);
  final remoteAddr = addresses.first;

  void flush() {
    final datagrams = transport.tick();
    for (final dg in datagrams) {
      socket.send(dg, remoteAddr, port);
    }
  }

  // Listen for incoming.
  socket.listen((event) {
    if (event != RawSocketEvent.read) return;
    final dg = socket.receive();
    if (dg == null) return;
    try {
      final diff = transport.recv(Uint8List.fromList(dg.data));
      if (diff == null || diff.isEmpty) return;

      final instrs = unmarshalHostMessage(diff);
      for (final hi in instrs) {
        if (hi.hoststring != null && hi.hoststring!.isNotEmpty) {
          final text = utf8.decode(hi.hoststring!, allowMalformed: true);
          print('=== hoststring (${hi.hoststring!.length} bytes) ===');
          print(text);
          print('=== end ===');
        }
        if (hi.width > 0 || hi.height > 0) {
          print('=== resize: ${hi.width}x${hi.height} ===');
        }
      }
    } catch (e) {
      print('recv error: $e');
    }
  });

  // Tick timer.
  Timer.periodic(const Duration(milliseconds: 20), (_) => flush());

  // Send initial keepalive.
  print('Sending initial keepalive...');
  transport.forceNextSend();
  flush();

  // Send resize.
  print('Sending resize 80x24...');
  transport.setPending(marshalUserMessage([
    UserInstruction(width: 80, height: 24),
  ]));
  flush();

  // Wait 5 seconds to collect all initial output (MOTD etc).
  print('Waiting 5 seconds for initial output...');
  await Future.delayed(const Duration(seconds: 5));

  // Send 'ls' + Enter.
  print('\nSending ls + Enter...');
  transport.setPending(marshalUserMessage([
    UserInstruction(keys: Uint8List.fromList(utf8.encode('ls\r'))),
  ]));
  flush();

  // Wait for response.
  await Future.delayed(const Duration(seconds: 3));

  print('\nDone.');
  socket.close();
  exit(0);
}
