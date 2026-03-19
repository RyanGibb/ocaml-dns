(* Minimal authoritative DNS server with optional DNSSEC signing.
   Uses plain Unix UDP sockets — no mirage dependencies needed. *)

open Dns

let ( let* ) = Result.bind

let read_file path =
  let ic = open_in path in
  let n = in_channel_length ic in
  let s = Bytes.create n in
  really_input ic s 0 n;
  close_in ic;
  s |> Bytes.unsafe_to_string

let load_zone zone =
  let data = read_file zone in
  let* rrs = Dns_zone.parse data in
  let domain = Domain_name.of_string_exn (Filename.basename zone) in
  let bad = Domain_name.Map.filter
      (fun name _ -> not (Domain_name.is_subdomain ~domain ~subdomain:name))
      rrs
  in
  if not (Domain_name.Map.is_empty bad) then
    Error (`Msg (Fmt.str "entries not in zone %a: %a"
                   Domain_name.pp domain Name_rr_map.pp bad))
  else
    let trie = Dns_trie.insert_map rrs Dns_trie.empty in
    let* () =
      Result.map_error
        (fun e -> `Msg (Fmt.to_to_string Dns_trie.pp_zone_check e))
        (Dns_trie.check trie)
    in
    Ok (domain, rrs)

let gen_ed25519 () : Dnssec.priv =
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  `ED25519 (priv, pub)

let sign_and_build rrs zone_name =
  let zone_raw = Domain_name.raw zone_name in
  match Dns_trie.lookup zone_raw Soa (Dns_trie.insert_map rrs Dns_trie.empty) with
  | Error _ ->
    Error (`Msg "no SOA found in zone")
  | Ok soa ->
    let zsk_priv = gen_ed25519 () in
    let ksk_priv = gen_ed25519 () in
    let now = Ptime_clock.now () in
    let inception = now in
    let expiration = match Ptime.add_span now (Ptime.Span.of_int_s (30 * 86400)) with
      | Some t -> t
      | None -> now
    in
    let signed = Dnssec.sign_zone zsk_priv ~ksk:ksk_priv
        ~inception ~expiration zone_raw soa rrs
    in
    let sign = Dnssec.make_signer ~zsk:zsk_priv ~inception ~expiration () in
    let ksk_dnskey = Dnssec.priv_to_dnskey
        ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone)) ksk_priv
    in
    Ok (signed, sign, ksk_dnskey)

let parse_addr = function
  | Unix.ADDR_INET (addr, port) ->
    let ip = match Ipaddr.of_string (Unix.string_of_inet_addr addr) with
      | Ok ip -> ip
      | Error _ -> Ipaddr.V4 Ipaddr.V4.localhost
    in
    (ip, port)
  | _ -> (Ipaddr.V4 Ipaddr.V4.localhost, 0)

let now () = Ptime_clock.now ()
let ts () = Int64.of_float (Unix.gettimeofday () *. 1e9)

let recv_tcp fd =
  let lenbuf = Bytes.create 2 in
  really_input fd lenbuf 0 2;
  let len = Bytes.get_uint16_be lenbuf 0 in
  let buf = Bytes.create len in
  really_input fd buf 0 len;
  Bytes.unsafe_to_string buf

let send_tcp fd data =
  let len = String.length data in
  let lenbuf = Bytes.create 2 in
  Bytes.set_uint16_be lenbuf 0 len;
  output_bytes fd lenbuf;
  output_string fd data;
  flush fd

let handle_tcp_client state sock _addr =
  let ic = Unix.in_channel_of_descr sock in
  let oc = Unix.out_channel_of_descr sock in
  let src_ip, src_port = parse_addr (Unix.getpeername sock) in
  (try
     while true do
       let data = recv_tcp ic in
       let s, answers, _notify, _n, _key =
         Dns_server.Primary.handle_buf !state (now ()) (ts ())
           `Tcp src_ip src_port data
       in
       state := s;
       List.iter (send_tcp oc) answers
     done
   with End_of_file | Sys_error _ -> ());
  (try Unix.close sock with Unix.Unix_error _ -> ())

let[@ocaml.warning "-21"] serve server port =
  let udp_fd = Unix.socket Unix.PF_INET Unix.SOCK_DGRAM 0 in
  Unix.setsockopt udp_fd Unix.SO_REUSEADDR true;
  Unix.bind udp_fd (Unix.ADDR_INET (Unix.inet_addr_any, port));
  let tcp_fd = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt tcp_fd Unix.SO_REUSEADDR true;
  Unix.bind tcp_fd (Unix.ADDR_INET (Unix.inet_addr_any, port));
  Unix.listen tcp_fd 5;
  let buf = Bytes.create 65535 in
  Logs.app (fun m -> m "listening on UDP+TCP port %d (ctrl-c to stop)" port);
  let state = ref server in
  while true do
    let readable, _, _ = Unix.select [udp_fd; tcp_fd] [] [] (-1.0) in
    List.iter (fun fd ->
      if fd == udp_fd then begin
        let n, sender = Unix.recvfrom udp_fd buf 0 (Bytes.length buf) [] in
        let src_ip, src_port = parse_addr sender in
        let data = Bytes.sub_string buf 0 n in
        let s, answers, _notify, _n, _key =
          Dns_server.Primary.handle_buf !state (now ()) (ts ())
            `Udp src_ip src_port data
        in
        state := s;
        List.iter (fun answer ->
            ignore (Unix.sendto udp_fd (Bytes.of_string answer) 0
                      (String.length answer) [] sender)
          ) answers
      end else begin
        let sock, addr = Unix.accept tcp_fd in
        ignore (Thread.create (handle_tcp_client state sock) addr)
      end
    ) readable
  done

let jump () port zonefile dnssec =
  Mirage_crypto_rng_unix.use_default ();
  match load_zone zonefile with
  | Error (`Msg msg) ->
    Format.eprintf "zone load error: %s@." msg;
    exit 1
  | Ok (zone_name, rrs) ->
    let trie, sign =
      if dnssec then
        match sign_and_build rrs zone_name with
        | Error (`Msg msg) ->
          Logs.err (fun m -> m "signing error: %s" msg);
          (Dns_trie.insert_map rrs Dns_trie.empty, None)
        | Ok (signed, sign_fn, ksk_dnskey) ->
          Logs.app (fun m -> m "DNSSEC enabled for zone %a" Domain_name.pp zone_name);
          let ds_key_tag = Dnskey.key_tag ksk_dnskey in
          Logs.app (fun m -> m "KSK key tag: %d" ds_key_tag);
          (match Dnssec.digest Ds.SHA256 (Domain_name.raw zone_name) ksk_dnskey with
           | Ok digest ->
             let ds = { Ds.key_tag = ds_key_tag;
                        algorithm = ksk_dnskey.Dnskey.algorithm;
                        digest_type = Ds.SHA256;
                        digest } in
             Logs.app (fun m -> m "DS record: %a. IN DS %a"
                          Domain_name.pp zone_name Ds.pp ds)
           | Error _ ->
             Logs.warn (fun m -> m "could not compute DS record"));
          (Dns_trie.insert_map signed Dns_trie.empty, Some sign_fn)
      else
        (Dns_trie.insert_map rrs Dns_trie.empty, None)
    in
    let server =
      Dns_server.Primary.create ?sign ~rng:Mirage_crypto_rng.generate trie
    in
    Logs.app (fun m -> m "serving zone %a" Domain_name.pp zone_name);
    serve server port

open Cmdliner

let port =
  Arg.(value & opt int 5354 & info [ "port"; "p" ] ~doc:"UDP port to listen on")

let zonefile =
  let doc = "Zone file (filename = zone origin, e.g. example.com)" in
  Arg.(required & pos 0 (some file) None & info [] ~doc ~docv:"ZONEFILE")

let dnssec =
  Arg.(value & flag & info [ "dnssec" ] ~doc:"Enable DNSSEC signing (auto-generates Ed25519 keys)")

let cmd =
  let term =
    Term.(const jump $ Dns_cli.setup_log $ port $ zonefile $ dnssec)
  and info = Cmd.info "oserver" ~version:"%%VERSION_NUM%%"
      ~doc:"Minimal authoritative DNS server"
  in
  Cmd.v info term

let () = exit (Cmd.eval cmd)
