--  Smtplib.Authentication -- body. The engine owns the SMTP AUTH framing and
--  the base64 wrapping (invariant AUTH-003); the mechanisms are pure state
--  machines. No secret octet ever reaches a structured error (AUTH-002).

with Smtplib.Internal.Codecs.Base64;
with Smtplib.Network.Clocks;
with Smtplib.Protocol.Commands;

with Smtplib.Authentication.Mechanisms;

package body Smtplib.Authentication is

   package B64 renames Smtplib.Internal.Codecs.Base64;
   package R renames Smtplib.Protocol_Replies;
   package Cmd renames Smtplib.Protocol.Commands;
   package Conns renames Smtplib.Network.Connections;
   package Clocks renames Smtplib.Network.Clocks;

   use type R.Parse_Status;
   use type R.Reply_Class;
   use type Conns.Write_Status;
   use type Conns.Read_Status;

   CRLF : constant String := ASCII.CR & ASCII.LF;

   ---------------------------------------------------------------------------
   --  Mechanism names
   ---------------------------------------------------------------------------

   function Mechanism_Token (Mechanism : Mechanism_Name) return String is
     (case Mechanism is
         when Mech_Plain              => "PLAIN",
         when Mech_Login              => "LOGIN",
         when Mech_Scram_Sha_256      => "SCRAM-SHA-256",
         when Mech_Scram_Sha_256_Plus => "SCRAM-SHA-256-PLUS",
         when Mech_Xoauth2            => "XOAUTH2",
         when Mech_Oauthbearer        => "OAUTHBEARER",
         when Mech_Cram_Md5           => "CRAM-MD5");

   function Upcase (S : String) return String is
      R2 : String := S;
   begin
      for C of R2 loop
         if C in 'a' .. 'z' then
            C := Character'Val (Character'Pos (C) - 32);
         end if;
      end loop;
      return R2;
   end Upcase;

   procedure Mechanism_Of
     (Token     : String;
      Mechanism : out Mechanism_Name;
      Found     : out Boolean)
   is
      U : constant String := Upcase (Token);
   begin
      Mechanism := Mech_Plain;
      Found := True;
      for M in Mechanism_Name loop
         if Mechanism_Token (M) = U then
            Mechanism := M;
            return;
         end if;
      end loop;
      Found := False;
   end Mechanism_Of;

   ---------------------------------------------------------------------------
   --  Declarations
   ---------------------------------------------------------------------------

   function Declaration_Of
     (Mechanism : Mechanism_Name;
      Limits    : Smtplib.Limits.Resource_Limits)
      return Mechanism_Declaration
   is
      D : Mechanism_Declaration;
   begin
      D.Name := Mechanism;
      D.Max_Challenge_Count := Limits.Max_Auth_Challenge_Count;
      D.Max_Challenge_Size := Limits.Max_Auth_Challenge_Size;
      D.Max_Response_Size := Limits.Max_Auth_Response_Size;
      D.Min_Tls := Tls_Required;
      case Mechanism is
         when Mech_Plain =>
            D.Reuses_Secret := True;
            D.Supports_Initial_Response := True;
         when Mech_Login =>
            D.Reuses_Secret := True;
            D.Supports_Initial_Response := False;
         when Mech_Scram_Sha_256 =>
            D.Reuses_Secret := False;
            D.Mutual_Auth := True;
            D.Supports_Initial_Response := True;
         when Mech_Scram_Sha_256_Plus =>
            D.Reuses_Secret := False;
            D.Mutual_Auth := True;
            D.Supports_Channel_Binding := True;
            D.Supports_Initial_Response := True;
            D.Min_Tls := Tls_With_Channel_Binding;
         when Mech_Xoauth2 =>
            D.Reuses_Secret := True;
            D.Is_Oauth := True;
            D.Supports_Initial_Response := True;
         when Mech_Oauthbearer =>
            D.Reuses_Secret := True;
            D.Is_Oauth := True;
            D.Supports_Initial_Response := True;
         when Mech_Cram_Md5 =>
            D.Reuses_Secret := True;
            D.Is_Legacy := True;
            D.Supports_Initial_Response := False;
      end case;
      return D;
   end Declaration_Of;

   ---------------------------------------------------------------------------
   --  Credentials
   ---------------------------------------------------------------------------

   procedure Set_Username (Cred : in out Credentials; Username : String) is
   begin
      Cred.User := Id_Text.Of_String (Username);
      Cred.User_Set := True;
   end Set_Username;

   procedure Set_Authzid (Cred : in out Credentials; Authzid : String) is
   begin
      Cred.Authz := Id_Text.Of_String (Authzid);
      Cred.Authz_Set := True;
   end Set_Authzid;

   procedure Set_Password (Cred : in out Credentials; Password : String) is
   begin
      Smtplib.Internal.Secrets.Set (Cred.Pass, Password);
      Cred.Pass_Set := True;
   end Set_Password;

   procedure Set_Token (Cred : in out Credentials; Token : String) is
   begin
      Smtplib.Internal.Secrets.Set (Cred.Token, Token);
      Cred.Token_Set := True;
   end Set_Token;

   procedure Clear (Cred : in out Credentials) is
   begin
      Cred.User_Set := False;
      Cred.User := Id_Text.Empty;
      Cred.Authz_Set := False;
      Cred.Authz := Id_Text.Empty;
      Cred.Pass_Set := False;
      Smtplib.Internal.Secrets.Clear (Cred.Pass);
      Cred.Token_Set := False;
      Smtplib.Internal.Secrets.Clear (Cred.Token);
   end Clear;

   function Password_Length (Cred : Credentials) return Natural is
     (Smtplib.Internal.Secrets.Length (Cred.Pass));

   procedure Read_Password
     (Cred : Credentials; Into : out Smtplib.Octet_Array; Last : out Natural) is
   begin
      Smtplib.Internal.Secrets.Read (Cred.Pass, Into, Last);
   end Read_Password;

   function Token_Length (Cred : Credentials) return Natural is
     (Smtplib.Internal.Secrets.Length (Cred.Token));

   procedure Read_Token
     (Cred : Credentials; Into : out Smtplib.Octet_Array; Last : out Natural) is
   begin
      Smtplib.Internal.Secrets.Read (Cred.Token, Into, Last);
   end Read_Token;

   ---------------------------------------------------------------------------
   --  Credential request
   ---------------------------------------------------------------------------

   function Make_Request
     (Server_Host               : String;
      Mechanism                 : Mechanism_Name;
      Tls_Active                : Boolean;
      Verified_Identity         : Boolean := False;
      Channel_Binding_Available : Boolean := False;
      Attempt                   : Positive := 1;
      Deadline_Reached          : Boolean := False;
      Cancelled                 : Boolean := False) return Credential_Request is
     (Host       => Id_Text.Of_String (Server_Host),
      Mech       => Mechanism,
      Secured    => Tls_Active,
      Verified   => Verified_Identity,
      Cb_Avail   => Channel_Binding_Available,
      Att        => Attempt,
      Past_Due   => Deadline_Reached,
      Was_Cancel => Cancelled);

   ---------------------------------------------------------------------------
   --  SASL messages
   ---------------------------------------------------------------------------

   function To_Message (Data : Smtplib.Octet_Array) return Sasl_Message is
      M : Sasl_Message;
   begin
      M.Len := Data'Length;
      for I in 0 .. Data'Length - 1 loop
         M.Data (1 + I) := Data (Data'First + I);
      end loop;
      return M;
   end To_Message;

   function To_Message (Text : String) return Sasl_Message is
      M : Sasl_Message;
   begin
      M.Len := Text'Length;
      for I in 0 .. Text'Length - 1 loop
         M.Data (1 + I) := Smtplib.Octet (Character'Pos (Text (Text'First + I)));
      end loop;
      return M;
   end To_Message;

   function To_String (Msg : Sasl_Message) return String is
      S : String (1 .. Msg.Len);
   begin
      for I in 0 .. Msg.Len - 1 loop
         S (1 + I) := Character'Val (Natural (Msg.Data (1 + I)));
      end loop;
      return S;
   end To_String;

   ---------------------------------------------------------------------------
   --  Errors
   ---------------------------------------------------------------------------

   function Auth_Error
     (Kind        : Smtplib.Errors.Error_Kind;
      Message_Key : String;
      Context     : String := "") return Smtplib.Errors.Error is
     (Smtplib.Errors.Make
        (Kind        => Kind,
         Domain      => Smtplib.Errors.Authentication_Domain,
         Phase       => Smtplib.Errors.Authentication_Phase,
         Message_Key => Message_Key,
         Context     => Context));

   ---------------------------------------------------------------------------
   --  Selection
   ---------------------------------------------------------------------------

   function Strength (Mechanism : Mechanism_Name) return Natural is
     (case Mechanism is
         when Mech_Scram_Sha_256_Plus => 6,
         when Mech_Scram_Sha_256      => 5,
         when Mech_Oauthbearer        => 4,
         when Mech_Xoauth2            => 4,
         when Mech_Cram_Md5           => 2,
         when Mech_Login              => 1,
         when Mech_Plain              => 1);

   function Require_Mechanism
     (Mechanism    : Mechanism_Name;
      Allow_Legacy : Boolean := False) return Selection_Policy is
     (Strategy              => Require_Specific,
      Required              => Mechanism,
      Allow_Insecure_Legacy => Allow_Legacy,
      others                => <>);

   function Prefer
     (Order        : Preference_List;
      Count        : Preference_Count;
      Allow_Legacy : Boolean := False) return Selection_Policy is
     (Strategy              => First_Preferred,
      Pref_Count            => Count,
      Preferences           => Order,
      Allow_Insecure_Legacy => Allow_Legacy,
      others                => <>);

   function Select_Mechanism
     (Policy                    : Selection_Policy;
      Server                    : Smtplib.Capabilities.Capability_Set;
      Tls_Active                : Boolean;
      Channel_Binding_Available : Boolean := False;
      Excluded                  : Mechanism_Set := [others => False])
      return Selection_Result
   is
      --  The strongest already-rejected password mechanism, for the
      --  no-downgrade rule.
      Rejected_Pw_Strength : Natural := 0;

      --  Channel-binding mechanisms are unusable without channel binding; the
      --  general TLS gate (AUTH-001) is enforced by the engine, not here, so a
      --  password mechanism can still be selected over a plaintext transport
      --  and then explicitly refused.
      function Transport_Ok (M : Mechanism_Name) return Boolean is
        (not Channel_Binding_Mechanisms (M)
         or else (Tls_Active and then Channel_Binding_Available));

      function Policy_Allows (M : Mechanism_Name) return Boolean is
        (case Policy.Strategy is
            when No_Authentication => False,
            when Require_Specific  => M = Policy.Required,
            when Oauth_Only        => Oauth_Mechanisms (M),
            when Password_Only     => Password_Mechanisms (M),
            when others            => True);

      function Is_Candidate (M : Mechanism_Name) return Boolean is
        (Smtplib.Capabilities.Has_Auth_Mechanism (Server, Mechanism_Token (M))
         and then not Excluded (M)
         and then Transport_Ok (M)
         and then Policy_Allows (M)
         and then (M /= Mech_Cram_Md5 or else Policy.Allow_Insecure_Legacy)
         and then
           (Policy.Allow_Downgrade_After_Reject
            or else not Password_Mechanisms (M)
            or else Strength (M) >= Rejected_Pw_Strength));

   begin
      for M in Mechanism_Name loop
         if Excluded (M) and then Password_Mechanisms (M) then
            Rejected_Pw_Strength :=
              Natural'Max (Rejected_Pw_Strength, Strength (M));
         end if;
      end loop;

      case Policy.Strategy is
         when No_Authentication =>
            return (Selected => False);

         when First_Preferred =>
            for I in 1 .. Policy.Pref_Count loop
               if Is_Candidate (Policy.Preferences (I)) then
                  return (Selected => True,
                          Mechanism => Policy.Preferences (I));
               end if;
            end loop;
            return (Selected => False);

         when others =>
            --  Strongest-available for every remaining strategy (the strategy
            --  narrows the candidate set via Policy_Allows).
            declare
               Best      : Mechanism_Name := Mech_Plain;
               Have_Best : Boolean := False;
            begin
               for M in Mechanism_Name loop
                  if Is_Candidate (M)
                    and then
                      (not Have_Best or else Strength (M) > Strength (Best))
                  then
                     Best := M;
                     Have_Best := True;
                  end if;
               end loop;
               if Have_Best then
                  return (Selected => True, Mechanism => Best);
               else
                  return (Selected => False);
               end if;
            end;
      end case;
   end Select_Mechanism;

   ---------------------------------------------------------------------------
   --  Transport helpers
   ---------------------------------------------------------------------------

   function Bytes (S : String) return Smtplib.Octet_Array is
      B : Smtplib.Octet_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         B (1 + I) := Smtplib.Octet (Character'Pos (S (S'First + I)));
      end loop;
      return B;
   end Bytes;

   procedure Send
     (Conn : in out Conns.Connection'Class;
      Data : Smtplib.Octet_Array;
      Ok   : out Boolean)
   is
      WR : Conns.Write_Result;
   begin
      Conn.Write_All (Data, WR);
      Ok := WR.Status = Conns.Fully_Written;
   end Send;

   procedure Read_Reply
     (Conn   : in out Conns.Connection'Class;
      Parser : in out R.Reply_Parser;
      Status : out R.Parse_Status)
   is
      Buf      : Smtplib.Octet_Array (1 .. 512);
      Last     : Natural;
      RS       : Conns.Read_Status;
      Consumed : Natural;
   begin
      while R.Status (Parser) = R.Incomplete loop
         Conn.Read (Buf, Last, RS);
         case RS is
            when Conns.Received =>
               R.Feed (Parser, Buf (Buf'First .. Last), Consumed);
            when Conns.End_Of_Stream | Conns.Read_Failed =>
               R.Notify_Closed (Parser);
               exit;
            when Conns.Read_Timed_Out | Conns.Read_Cancelled =>
               exit;
         end case;
      end loop;
      Status := R.Status (Parser);
   end Read_Reply;

   ---------------------------------------------------------------------------
   --  The engine
   ---------------------------------------------------------------------------

   procedure Authenticate
     (Conn              : in out Network.Connections.Connection'Class;
      Provider          : in out Credential_Provider'Class;
      Server            : Smtplib.Capabilities.Capability_Set;
      Policy            : Selection_Policy;
      Server_Host       : String;
      Tls_Active        : Boolean;
      Random            : in out Smtplib.Extensions.Random_Source'Class;
      Context           : Network.Connections.Operation_Context;
      Tls_Meta          : Smtplib.Tls.Tls_Metadata := Smtplib.Tls.No_Metadata;
      Verified_Identity : Boolean := False;
      Mode              : Smtplib.Protocol_Replies.Parse_Mode :=
        Smtplib.Protocol_Replies.Strict;
      Attempt           : Positive := 1;
      Excluded          : Mechanism_Set := [others => False];
      Result            : out Auth_Result)
   is
      use type Smtplib.Tls.Channel_Binding_Kind;

      Limits : constant Smtplib.Limits.Resource_Limits := Context.Limits;
      Cb_Available : constant Boolean :=
        Smtplib.Tls.Binding_Kind (Tls_Meta) /= Smtplib.Tls.No_Channel_Binding;

      Cred   : Credentials;
      Sel    : Selection_Result;
      Mech   : Mechanism_Name := Mech_Plain;
      Decl   : Mechanism_Declaration;

      procedure Fail
        (O        : Auth_Outcome;
         E        : Smtplib.Errors.Error;
         Reusable : Boolean := True) is
      begin
         Result :=
           (The_Outcome => O,
            Mech        => Mech,
            Mech_Chosen => Sel.Selected,
            Reusable    => Reusable,
            Err         => E,
            Notes       => Smtplib.Results.No_Warnings);
      end Fail;

      --  Drive the whole AUTH exchange for the chosen mechanism M. The engine
      --  owns every byte on the wire; M only produces and consumes SASL octets.
      procedure Run (M : in out Sasl_Mechanism'Class) is
         Parser  : R.Reply_Parser :=
           R.New_Parser (Limits, Mode, Smtplib.Errors.Authentication_Phase);
         Init    : Sasl_Message;
         Has_Ir  : Boolean;
         Wrote   : Boolean;
         PS      : R.Parse_Status;
         Rounds  : Natural := 0;
         Max_Ch  : constant Natural := Natural (Limits.Max_Auth_Challenge_Count);

         procedure Send_Response_Line (Msg : Sasl_Message; Ok : out Boolean) is
            Text : constant String :=
              (if Length (Msg) = 0 then "" else B64.Encode (To_Octets (Msg)));
         begin
            Send (Conn, Bytes (Text & CRLF), Ok);
         end Send_Response_Line;

      begin
         M.Begin_Auth (Cred, Init, Has_Ir);

         --  1. Send "AUTH mech [initial-response]".
         if Has_Ir then
            declare
               Ir  : constant String :=
                 (if Length (Init) = 0 then "=" else B64.Encode (To_Octets (Init)));
               Command : constant Cmd.Command :=
                 Cmd.Auth (Mechanism_Token (Mech), Ir, Has_Initial => True);
            begin
               if not Cmd.Is_Valid (Command) then
                  Fail (Protocol_Failure,
                        Auth_Error (Smtplib.Errors.Internal_Error,
                                    "smtplib.auth.command-invalid"),
                        Reusable => False);
                  return;
               end if;
               Send (Conn, Cmd.Wire (Command), Wrote);
            end;
         else
            declare
               Command : constant Cmd.Command :=
                 Cmd.Auth (Mechanism_Token (Mech));
            begin
               Send (Conn, Cmd.Wire (Command), Wrote);
            end;
         end if;

         if not Wrote then
            Fail (Protocol_Failure,
                  Auth_Error (Smtplib.Errors.Unavailable,
                              "smtplib.auth.write-failed"),
                  Reusable => False);
            return;
         end if;

         --  2. Drive the challenge/response loop.
         loop
            Read_Reply (Conn, Parser, PS);
            if PS /= R.Complete then
               Fail (Protocol_Failure,
                     Auth_Error (Smtplib.Errors.Malformed_Input,
                                 "smtplib.auth.no-reply"),
                     Reusable => False);
               return;
            end if;

            declare
               Rep : constant R.Reply := R.Current_Reply (Parser);
            begin
               if R.Is_Positive (Rep) then
                  --  A 235: success -- but a mutual-auth mechanism must have
                  --  verified the server signature first.
                  if M.Requires_Mutual_Auth
                    and then not M.Mutual_Auth_Verified
                  then
                     Fail (Rejected,
                           Auth_Error (Smtplib.Errors.Verification_Failed,
                                       "smtplib.auth.server-signature-missing"));
                     return;
                  end if;
                  Result :=
                    (The_Outcome => Authenticated,
                     Mech        => Mech,
                     Mech_Chosen => True,
                     Reusable    => True,
                     Err         => Auth_Error (Smtplib.Errors.Internal_Error,
                                                "smtplib.auth.none"),
                     Notes       =>
                       (if Mech = Mech_Cram_Md5
                        then Smtplib.Results.Append
                               (Smtplib.Results.No_Warnings,
                                Smtplib.Results.Make_Warning
                                  (Smtplib.Results.Insecure_Authentication_Enabled,
                                   "cram-md5"))
                        else Smtplib.Results.No_Warnings));
                  return;

               elsif R.Class (Rep) = R.Positive_Intermediate then
                  --  A 334 challenge.
                  Rounds := Rounds + 1;
                  if Rounds > Max_Ch then
                     Fail (Protocol_Failure,
                           Auth_Error (Smtplib.Errors.Limit_Exceeded,
                                       "smtplib.auth.too-many-challenges"),
                           Reusable => False);
                     return;
                  end if;

                  declare
                     Chal_Text : constant String := R.Line (Rep, 1);
                  begin
                     if Chal_Text'Length > 0
                       and then not B64.Is_Valid (Chal_Text)
                     then
                        Fail (Protocol_Failure,
                              Auth_Error (Smtplib.Errors.Malformed_Input,
                                          "smtplib.auth.bad-challenge"),
                              Reusable => False);
                        return;
                     end if;

                     declare
                        Challenge : constant Smtplib.Octet_Array :=
                          (if Chal_Text'Length = 0 then [1 .. 0 => 0]
                           else B64.Decode (Chal_Text));
                        Out_Msg   : Sasl_Message;
                        Action    : Step_Action;
                        Ok        : Boolean;
                     begin
                        M.Step (Cred, Challenge, Out_Msg, Action);
                        case Action is
                           when Send_Response =>
                              Send_Response_Line (Out_Msg, Ok);
                           when Send_Empty_Response =>
                              Send (Conn, Bytes (CRLF), Ok);
                           when Cancel_Auth =>
                              Send (Conn, Bytes ("*" & CRLF), Ok);
                              --  Read and discard the server's final rejection.
                              R.Reset (Parser);
                              Read_Reply (Conn, Parser, PS);
                              Fail (Rejected,
                                    Auth_Error
                                      (Smtplib.Errors.Verification_Failed,
                                       (if M.Requires_Mutual_Auth
                                        then "smtplib.auth.server-verification-failed"
                                        else "smtplib.auth.mechanism-aborted")));
                              return;
                        end case;
                        if not Ok then
                           Fail (Protocol_Failure,
                                 Auth_Error (Smtplib.Errors.Unavailable,
                                             "smtplib.auth.write-failed"),
                                 Reusable => False);
                           return;
                        end if;
                     end;
                  end;
                  R.Reset (Parser);

               else
                  --  A 4xx / 5xx: the server rejected the exchange. The session
                  --  itself stays synchronized and reusable; no secret is put
                  --  in the error (AUTH-002).
                  Fail (Rejected,
                        Auth_Error (Smtplib.Errors.Rejected,
                                    "smtplib.auth.rejected"));
                  return;
               end if;
            end;
         end loop;
      end Run;

   begin
      --  Selection.
      Sel :=
        Select_Mechanism (Policy, Server, Tls_Active, Cb_Available, Excluded);

      if Policy.Strategy = No_Authentication then
         Result :=
           (The_Outcome => No_Authentication,
            Mech        => Mech,
            Mech_Chosen => False,
            Reusable    => True,
            Err         => Auth_Error (Smtplib.Errors.Internal_Error,
                                       "smtplib.auth.none"),
            Notes       => Smtplib.Results.No_Warnings);
         return;
      end if;

      if not Sel.Selected then
         Fail (No_Mechanism_Available,
               Auth_Error (Smtplib.Errors.Not_Supported,
                           "smtplib.auth.no-acceptable-mechanism"));
         return;
      end if;

      Mech := Sel.Mechanism;
      Decl := Declaration_Of (Mech, Limits);

      --  AUTH-001: a mechanism that requires TLS is refused with NO wire write
      --  when the transport is not secured.
      if Decl.Min_Tls in Tls_Required | Tls_With_Channel_Binding
        and then not Tls_Active
      then
         Fail (Tls_Required,
               Auth_Error (Smtplib.Errors.Permission_Denied,
                           "smtplib.auth.tls-required",
                           Mechanism_Token (Mech)));
         return;
      end if;

      if Decl.Min_Tls = Tls_With_Channel_Binding
        and then not Cb_Available
      then
         Fail (No_Mechanism_Available,
               Auth_Error (Smtplib.Errors.Not_Supported,
                           "smtplib.auth.channel-binding-required"));
         return;
      end if;

      --  Obtain credentials on demand; they are not retained past this scope.
      declare
         Status : Provision_Status;
         Req    : constant Credential_Request :=
           Make_Request
             (Server_Host               => Server_Host,
              Mechanism                 => Mech,
              Tls_Active                => Tls_Active,
              Verified_Identity         => Verified_Identity,
              Channel_Binding_Available => Cb_Available,
              Attempt                   => Attempt,
              Deadline_Reached          => Clocks.Deadline_Reached (Context),
              Cancelled                 => Clocks.Cancel_Requested (Context));
      begin
         Provider.Provide (Req, Cred, Status);
         if Status /= Credentials_Provided then
            Fail (Credentials_Unavailable,
                  Auth_Error (Smtplib.Errors.Unavailable,
                              "smtplib.auth.credentials-unavailable"));
            return;
         end if;
      end;

      --  Run the exchange with the chosen mechanism.
      case Mech is
         when Mech_Plain =>
            declare
               M : Mechanisms.Plain_Mechanism;
            begin
               Mechanisms.Init (M);
               Run (M);
            end;
         when Mech_Login =>
            declare
               M : Mechanisms.Login_Mechanism;
            begin
               Mechanisms.Init (M);
               Run (M);
            end;
         when Mech_Scram_Sha_256 =>
            declare
               M : Mechanisms.Scram_Mechanism;
            begin
               Mechanisms.Init_Scram (M, Mechanisms.Make_Nonce (Random));
               Run (M);
            end;
         when Mech_Scram_Sha_256_Plus =>
            declare
               M       : Mechanisms.Scram_Mechanism;
               Cb_Type : constant String :=
                 (if Smtplib.Tls.Binding_Kind (Tls_Meta)
                       = Smtplib.Tls.Tls_Exporter
                  then "tls-exporter" else "tls-server-end-point");
            begin
               Mechanisms.Init_Scram_Plus
                 (M, Mechanisms.Make_Nonce (Random), Cb_Type,
                  Smtplib.Tls.Binding_Data (Tls_Meta));
               Run (M);
            end;
         when Mech_Xoauth2 =>
            declare
               M : Mechanisms.Xoauth2_Mechanism;
            begin
               Mechanisms.Init (M);
               Run (M);
            end;
         when Mech_Oauthbearer =>
            declare
               M : Mechanisms.Oauthbearer_Mechanism;
            begin
               Mechanisms.Init_Oauthbearer (M, Server_Host);
               Run (M);
            end;
         when Mech_Cram_Md5 =>
            declare
               M : Mechanisms.Cram_Md5_Mechanism;
            begin
               Mechanisms.Init (M);
               Run (M);
            end;
      end case;

      --  Credentials go out of scope here and are wiped by finalization; the
      --  engine never retains them (section 17).
   end Authenticate;

end Smtplib.Authentication;
