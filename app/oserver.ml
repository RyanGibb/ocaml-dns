(* Authoritative DNS server with DNSSEC signing.
   Supports offline KSK: generate keys and sign DNSKEY offline,
   then serve with only the ZSK on the server.

   Usage:
     oserver keygen -o ksk.key        # generate Ed25519 key pair
     oserver keygen -o zsk.key
     oserver sign-dnskey --ksk ksk.key --zsk zsk.key \
       --zone example.com -o dnskey.bundle   # sign DNSKEY offline
     oserver serve --zsk zsk.key --dnskey-bundle dnskey.bundle \
       -p 5354 example.com            # serve with ZSK only *)

open Dns

let ( let* ) = Result.bind

let read_file path =
  let ic = open_in path in
  let n = in_channel_length ic in
  let s = Bytes.create n in
  really_input ic s 0 n;
  close_in ic;
  Bytes.unsafe_to_string s

let write_file path data =
  let oc = open_out_bin path in
  output_string oc data;
  close_out oc

(* Key file format: 1 byte algorithm tag + raw private key bytes.
   Algorithm tags: 1=Ed25519 *)
let write_key path (key : Dnssec.priv) =
  let data = match key with
    | `ED25519 (priv, _pub) ->
      let seed = Mirage_crypto_ec.Ed25519.priv_to_octets priv in
      String.make 1 '\001' ^ seed
    | _ -> failwith "unsupported key algorithm"
  in
  write_file path data

let read_key path : (Dnssec.priv, [> `Msg of string]) result =
  let data = read_file path in
  if String.length data < 2 then Error (`Msg "key file too short")
  else match Char.code data.[0] with
    | 1 ->
      let seed = String.sub data 1 (String.length data - 1) in
      (match Mirage_crypto_ec.Ed25519.priv_of_octets seed with
       | Ok priv ->
         let pub = Mirage_crypto_ec.Ed25519.pub_of_priv priv in
         Ok (`ED25519 (priv, pub))
       | Error e -> Error (`Msg (Fmt.to_to_string Mirage_crypto_ec.pp_error e)))
    | n -> Error (`Msg (Fmt.str "unknown key algorithm tag %d" n))

(* DNSKEY bundle format: contains DNSKEY public records + RRSIG.
   Binary: "DNSB" magic, then length-prefixed fields.
   This is produced offline by sign-dnskey and loaded by the server. *)

let ptime_to_int32 t =
  let span = Ptime.to_span t in
  Int32.of_float (Ptime.Span.to_float_s span)

let ptime_of_int32 i =
  match Ptime.Span.of_float_s (Int32.to_float i) with
  | None -> Ptime.epoch
  | Some span ->
    match Ptime.of_span span with
    | Some t -> t
    | None -> Ptime.epoch

let write_bundle path ~zone_name ~dnskeys ~dnskey_rrsig =
  let buf = Buffer.create 256 in
  let add_u8 n = Buffer.add_char buf (Char.chr (n land 0xff)) in
  let add_u16 n =
    add_u8 (n lsr 8); add_u8 (n land 0xff) in
  let add_u32 n =
    add_u16 (Int32.to_int (Int32.shift_right_logical n 16));
    add_u16 (Int32.to_int (Int32.logand n 0xFFFFl)) in
  let add_str s =
    add_u16 (String.length s); Buffer.add_string buf s in
  (* Magic *)
  Buffer.add_string buf "DNSB";
  (* Zone name *)
  let zone_str = Domain_name.to_string zone_name in
  add_str zone_str;
  (* DNSKEY records *)
  let (ttl, dnskey_set) = dnskeys in
  let keys = Rr_map.Dnskey_set.elements dnskey_set in
  add_u32 ttl;
  add_u16 (List.length keys);
  List.iter (fun (dk : Dnskey.t) ->
      add_u16 (let flag_val = function
            | `Zone -> 256 | `Revoke -> 128 | `Secure_entry_point -> 1 in
          Dnskey.F.fold (fun f acc -> acc + flag_val f) dk.flags 0);
      add_u8 (Dnskey.algorithm_to_int dk.algorithm);
      add_str dk.key
    ) keys;
  (* RRSIG *)
  let (rrsig_ttl, rrsig_set) = dnskey_rrsig in
  let rrsigs = Rr_map.Rrsig_set.elements rrsig_set in
  add_u32 rrsig_ttl;
  add_u16 (List.length rrsigs);
  List.iter (fun (rr : Rrsig.t) ->
      add_u16 rr.type_covered;
      add_u8 (Dnskey.algorithm_to_int rr.algorithm);
      add_u8 rr.label_count;
      add_u32 rr.original_ttl;
      add_u32 (ptime_to_int32 rr.signature_expiration);
      add_u32 (ptime_to_int32 rr.signature_inception);
      add_u16 rr.key_tag;
      let signer = Domain_name.to_string rr.signer_name in
      add_str signer;
      add_str rr.signature
    ) rrsigs;
  write_file path (Buffer.contents buf)

let read_bundle path =
  let data = read_file path in
  let off = ref 0 in
  let get_u8 () =
    let v = Char.code data.[!off] in incr off; v in
  let get_u16 () =
    let hi = get_u8 () in let lo = get_u8 () in (hi lsl 8) lor lo in
  let get_u32 () =
    let hi = get_u16 () in let lo = get_u16 () in
    Int32.logor (Int32.shift_left (Int32.of_int hi) 16) (Int32.of_int lo) in
  let get_str () =
    let len = get_u16 () in
    let s = String.sub data !off len in off := !off + len; s in
  (* Magic *)
  let magic = String.sub data 0 4 in
  off := 4;
  if magic <> "DNSB" then Error (`Msg "invalid DNSKEY bundle (bad magic)")
  else
  (* Zone name *)
  let zone_str = get_str () in
  let zone_name = Domain_name.raw (Domain_name.of_string_exn zone_str) in
  (* DNSKEY records *)
  let ttl = get_u32 () in
  let nkeys = get_u16 () in
  let keys = List.init nkeys (fun _ ->
      let flags = Dnskey.decode_flags (get_u16 ()) in
      let algorithm = Dnskey.int_to_algorithm (get_u8 ()) in
      let key = get_str () in
      { Dnskey.flags; algorithm; key }
    ) in
  let dnskeys = (ttl, Rr_map.Dnskey_set.of_list keys) in
  (* RRSIG *)
  let rrsig_ttl = get_u32 () in
  let nrrsigs = get_u16 () in
  let rrsigs = List.init nrrsigs (fun _ ->
      let type_covered = get_u16 () in
      let algorithm = Dnskey.int_to_algorithm (get_u8 ()) in
      let label_count = get_u8 () in
      let original_ttl = get_u32 () in
      let signature_expiration = ptime_of_int32 (get_u32 ()) in
      let signature_inception = ptime_of_int32 (get_u32 ()) in
      let key_tag = get_u16 () in
      let signer_str = get_str () in
      let signer_name = Domain_name.raw (Domain_name.of_string_exn signer_str) in
      let signature = get_str () in
      { Rrsig.type_covered; algorithm; label_count; original_ttl;
        signature_expiration; signature_inception; key_tag;
        signer_name; signature }
    ) in
  let dnskey_rrsig = (rrsig_ttl, Rr_map.Rrsig_set.of_list rrsigs) in
  Ok (zone_name, dnskeys, dnskey_rrsig)

(* === Zone loading === *)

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

(* === Network === *)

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

let[@ocaml.warning "-21"] serve_loop server port =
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

(* === Subcommand: keygen === *)

let keygen () output =
  Mirage_crypto_rng_unix.use_default ();
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  let key : Dnssec.priv = `ED25519 (priv, pub) in
  write_key output key;
  let dnskey = Dnssec.priv_to_dnskey key in
  Format.printf "wrote %s (Ed25519, key tag %d)@." output (Dnskey.key_tag dnskey)

(* === Subcommand: sign-dnskey === *)

let sign_dnskey () ksk_file zsk_file zone_str output =
  Mirage_crypto_rng_unix.use_default ();
  match read_key ksk_file, read_key zsk_file with
  | Error (`Msg e), _ | _, Error (`Msg e) ->
    Format.eprintf "key read error: %s@." e; exit 1
  | Ok ksk, Ok zsk ->
    let zone_name = Domain_name.raw (Domain_name.of_string_exn zone_str) in
    let ksk_dnskey = Dnssec.priv_to_dnskey
        ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone)) ksk in
    let zsk_dnskey = Dnssec.priv_to_dnskey zsk in
    let dnskey_set = Rr_map.Dnskey_set.of_list [ksk_dnskey; zsk_dnskey] in
    let dnskeys = (3600l, dnskey_set) in
    let now = Ptime_clock.now () in
    let expiration = match Ptime.add_span now (Ptime.Span.of_int_s (30 * 86400)) with
      | Some t -> t | None -> now in
    (* Sign the DNSKEY RRset with the KSK *)
    match Dnssec.sign
            ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone))
            ksk ~signer_name:zone_name ~inception:now ~expiration
            zone_name Rr_map.Dnskey dnskeys with
    | Error (`Msg e) ->
      Format.eprintf "signing failed: %s@." e; exit 1
    | Ok rrsig ->
      let rrsig_set = (3600l, Rr_map.Rrsig_set.singleton rrsig) in
      write_bundle output ~zone_name ~dnskeys ~dnskey_rrsig:rrsig_set;
      Format.printf "wrote %s@." output;
      Format.printf "KSK key tag: %d@." (Dnskey.key_tag ksk_dnskey);
      (match Dnssec.digest Ds.SHA256 zone_name ksk_dnskey with
       | Ok digest ->
         let ds = { Ds.key_tag = Dnskey.key_tag ksk_dnskey;
                    algorithm = ksk_dnskey.Dnskey.algorithm;
                    digest_type = Ds.SHA256; digest } in
         Format.printf "DS record: %s. IN DS %a@."
           zone_str Ds.pp ds
       | Error _ ->
         Format.eprintf "warning: could not compute DS record@.")

(* === Subcommand: serve === *)

let serve () port zonefile zsk_file bundle_file =
  Mirage_crypto_rng_unix.use_default ();
  match load_zone zonefile with
  | Error (`Msg msg) ->
    Format.eprintf "zone load error: %s@." msg; exit 1
  | Ok (zone_name, rrs) ->
    let zone_raw = Domain_name.raw zone_name in
    (* Read ZSK *)
    let zsk = match read_key zsk_file with
      | Ok k -> k
      | Error (`Msg e) -> Format.eprintf "ZSK read error: %s@." e; exit 1
    in
    (* Read DNSKEY bundle *)
    let (_bzone, dnskeys, dnskey_rrsig) = match read_bundle bundle_file with
      | Ok b -> b
      | Error (`Msg e) -> Format.eprintf "bundle read error: %s@." e; exit 1
    in
    (* Add DNSKEY records and RRSIG to zone entries *)
    let apex_rrmap = match Domain_name.Map.find zone_raw rrs with
      | None -> Rr_map.empty | Some m -> m in
    let apex_rrmap = Rr_map.add Rr_map.Dnskey dnskeys apex_rrmap in
    let apex_rrmap = Rr_map.add Rr_map.Rrsig dnskey_rrsig apex_rrmap in
    let rrs = Domain_name.Map.add zone_raw apex_rrmap rrs in
    (* Sign zone with ZSK only (DNSKEY RRSIG already present) *)
    let soa = match Dns_trie.lookup zone_raw Soa
                      (Dns_trie.insert_map rrs Dns_trie.empty) with
      | Ok soa -> soa
      | Error _ -> Format.eprintf "no SOA in zone@."; exit 1
    in
    let now = Ptime_clock.now () in
    let expiration = match Ptime.add_span now (Ptime.Span.of_int_s (30 * 86400)) with
      | Some t -> t | None -> now in
    let signed = Dnssec.sign_zone zsk
        ~inception:now ~expiration zone_raw soa rrs in
    let sign = Dnssec.make_signer ~zsk ~inception:now ~expiration () in
    let trie = Dns_trie.insert_map signed Dns_trie.empty in
    let server =
      Dns_server.Primary.create ~sign ~rng:Mirage_crypto_rng.generate trie
    in
    (* Print info *)
    let (_, dnskey_set) = dnskeys in
    Rr_map.Dnskey_set.iter (fun dk ->
        if Dnskey.F.mem `Secure_entry_point dk.Dnskey.flags then begin
          Logs.app (fun m -> m "KSK key tag: %d" (Dnskey.key_tag dk));
          (match Dnssec.digest Ds.SHA256 zone_raw dk with
           | Ok digest ->
             let ds = { Ds.key_tag = Dnskey.key_tag dk;
                        algorithm = dk.Dnskey.algorithm;
                        digest_type = Ds.SHA256; digest } in
             Logs.app (fun m -> m "DS record: %a. IN DS %a"
                          Domain_name.pp zone_name Ds.pp ds)
           | Error _ -> ())
        end
      ) dnskey_set;
    Logs.app (fun m -> m "DNSSEC enabled for zone %a (ZSK only, offline KSK)"
                 Domain_name.pp zone_name);
    serve_loop server port

(* === CLI === *)

open Cmdliner

let setup_log = Dns_cli.setup_log

let keygen_cmd =
  let output =
    Arg.(required & opt (some string) None &
         info ["o"; "out"] ~doc:"Output key file path" ~docv:"FILE") in
  let term = Term.(const keygen $ setup_log $ output)
  and info = Cmd.info "keygen" ~doc:"Generate an Ed25519 key pair" in
  Cmd.v info term

let sign_dnskey_cmd =
  let ksk_file =
    Arg.(required & opt (some file) None &
         info ["ksk"] ~doc:"KSK private key file" ~docv:"FILE") in
  let zsk_file =
    Arg.(required & opt (some file) None &
         info ["zsk"] ~doc:"ZSK private key file" ~docv:"FILE") in
  let zone =
    Arg.(required & opt (some string) None &
         info ["zone"] ~doc:"Zone name (e.g. example.com)" ~docv:"ZONE") in
  let output =
    Arg.(required & opt (some string) None &
         info ["o"; "out"] ~doc:"Output bundle file" ~docv:"FILE") in
  let term = Term.(const sign_dnskey $ setup_log $ ksk_file $ zsk_file $ zone $ output)
  and info = Cmd.info "sign-dnskey"
      ~doc:"Sign DNSKEY RRset with KSK (offline)" in
  Cmd.v info term

let serve_cmd =
  let port =
    Arg.(value & opt int 5354 & info ["p"; "port"] ~doc:"Listen port") in
  let zonefile =
    Arg.(required & pos 0 (some file) None &
         info [] ~doc:"Zone file" ~docv:"ZONEFILE") in
  let zsk_file =
    Arg.(required & opt (some file) None &
         info ["zsk"] ~doc:"ZSK private key file" ~docv:"FILE") in
  let bundle_file =
    Arg.(required & opt (some file) None &
         info ["dnskey-bundle"] ~doc:"DNSKEY bundle (from sign-dnskey)" ~docv:"FILE") in
  let term = Term.(const serve $ setup_log $ port $ zonefile $ zsk_file $ bundle_file)
  and info = Cmd.info "serve"
      ~doc:"Serve zone with DNSSEC (ZSK only, offline KSK)" in
  Cmd.v info term

let cmd =
  let info = Cmd.info "oserver" ~version:"%%VERSION_NUM%%"
      ~doc:"Authoritative DNS server with DNSSEC" in
  Cmd.group info [keygen_cmd; sign_dnskey_cmd; serve_cmd]

let () = exit (Cmd.eval cmd)
