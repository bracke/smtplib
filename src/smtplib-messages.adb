--  Implementation of Smtplib.Messages: the mutable builder, finalization with
--  the retry-stability freeze (invariant MIME-003), and explicit envelope
--  derivation (section 22).
package body Smtplib.Messages is

   use all type Smtplib.Errors.Error_Kind;
   use all type Smtplib.Errors.Error_Domain;
   use all type Smtplib.Errors.Operation_Phase;

   ---------------------------------------------------------------------------
   --  Internal outcome helpers
   ---------------------------------------------------------------------------

   Success_Outcome : constant Build_Outcome := (Ok => True);

   function Fail
     (Kind   : Smtplib.Errors.Error_Kind;
      Key    : String;
      Domain : Smtplib.Errors.Error_Domain := Message_Domain)
      return Build_Outcome
   is
     (Ok        => False,
      The_Error =>
        Smtplib.Errors.Make
          (Kind        => Kind,
           Domain      => Domain,
           Phase       => Preparation_Phase,
           Message_Key => Key));

   ---------------------------------------------------------------------------
   --  Boundary delimiter
   ---------------------------------------------------------------------------

   function Make_Boundary (Text : String) return Boundary_Delimiter is
     (Text => Boundary_Store.Clamp (Text));

   function To_String (Item : Boundary_Delimiter) return String is
     (Boundary_Store.To_String (Item.Text));

   ---------------------------------------------------------------------------
   --  Outcome accessors
   ---------------------------------------------------------------------------

   function Is_Success (Outcome : Build_Outcome) return Boolean is
     (Outcome.Ok);

   function Error (Outcome : Build_Outcome) return Smtplib.Errors.Error is
     (Outcome.The_Error);

   function Is_Success (Outcome : Envelope_Outcome) return Boolean is
     (Outcome.Ok);

   function Value (Outcome : Envelope_Outcome) return Smtplib.Envelopes.Envelope
   is (Outcome.The_Value);

   function Error (Outcome : Envelope_Outcome) return Smtplib.Errors.Error is
     (Outcome.The_Error);

   ---------------------------------------------------------------------------
   --  Builder construction and setters
   ---------------------------------------------------------------------------

   function New_Builder
     (Limits : Smtplib.Headers.Header_Limits :=
        Smtplib.Headers.Default_Header_Limits) return Message_Builder is
   begin
      return B : Message_Builder do
         B.Limits := Limits;
      end return;
   end New_Builder;

   procedure Set_From
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Mailbox_List) is
   begin
      Builder.From_Value := Value;
      Builder.Has_From := True;
   end Set_From;

   procedure Set_Sender
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Mailbox) is
   begin
      Builder.Sender_Value := Value;
      Builder.Has_Sender := True;
   end Set_Sender;

   procedure Set_Reply_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Address_List) is
   begin
      Builder.Reply_To_Value := Value;
      Builder.Has_Reply_To := True;
   end Set_Reply_To;

   procedure Add_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome)
   is
      use Smtplib.Headers;
   begin
      if Count (Builder.To_Value) >= Max_List_Addresses then
         Outcome := Fail (Limit_Exceeded, "smtplib.message.too-many-addresses");
      else
         Builder.To_Value := Append (Builder.To_Value, Value);
         Outcome := Success_Outcome;
      end if;
   end Add_To;

   procedure Add_Cc
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome)
   is
      use Smtplib.Headers;
   begin
      if Count (Builder.Cc_Value) >= Max_List_Addresses then
         Outcome := Fail (Limit_Exceeded, "smtplib.message.too-many-addresses");
      else
         Builder.Cc_Value := Append (Builder.Cc_Value, Value);
         Outcome := Success_Outcome;
      end if;
   end Add_Cc;

   procedure Add_Bcc
     (Builder : in out Message_Builder;
      Value   : Smtplib.Addresses.Header_Address;
      Outcome : out Build_Outcome)
   is
      use Smtplib.Headers;
   begin
      if Count (Builder.Bcc_Value) >= Max_List_Addresses then
         Outcome := Fail (Limit_Exceeded, "smtplib.message.too-many-addresses");
      else
         Builder.Bcc_Value := Append (Builder.Bcc_Value, Value);
         Outcome := Success_Outcome;
      end if;
   end Add_Bcc;

   procedure Set_Subject
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Semantic_Text) is
   begin
      Builder.Subject_Value := Value;
      Builder.Has_Subject := True;
   end Set_Subject;

   procedure Set_Date
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Header_Date) is
   begin
      Builder.Date_Value := Value;
      Builder.Has_Date := True;
   end Set_Date;

   procedure Set_Message_Id
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id) is
   begin
      Builder.Message_Id_Value := Value;
      Builder.Has_Message_Id := True;
   end Set_Message_Id;

   procedure Set_In_Reply_To
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id_List) is
   begin
      Builder.In_Reply_To_Value := Value;
      Builder.Has_In_Reply_To := True;
   end Set_In_Reply_To;

   procedure Set_References
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Message_Id_List) is
   begin
      Builder.References_Value := Value;
      Builder.Has_References := True;
   end Set_References;

   procedure Set_Mime_Version
     (Builder : in out Message_Builder;
      Value   : Smtplib.Headers.Mime_Version) is
   begin
      Builder.Mime_Version_Value := Value;
      Builder.Has_Mime_Version := True;
   end Set_Mime_Version;

   procedure Set_Mime_Root
     (Builder : in out Message_Builder;
      Value   : Smtplib.Mime.Mime_Tree) is
   begin
      Builder.Root_Value := Value;
      Builder.Has_Root := True;
   end Set_Mime_Root;

   procedure Add_Custom_Field
     (Builder : in out Message_Builder;
      Name    : String;
      Value   : String;
      Outcome : out Build_Outcome)
   is
      use Smtplib.Headers;
      NR : constant Name_Result := Make_Field_Name (Name, Builder.Limits);
   begin
      if not Is_Success (NR) then
         Outcome := (Ok => False, The_Error => Smtplib.Headers.Error (NR));
         return;
      end if;

      declare
         VR : constant Semantic_Result :=
           Make_Semantic_Text (Value, Builder.Limits);
      begin
         if not Is_Success (VR) then
            Outcome := (Ok => False, The_Error => Smtplib.Headers.Error (VR));
            return;
         end if;
      end;

      if Builder.Custom_Count >= Max_Builder_Custom_Fields then
         Outcome :=
           Fail (Limit_Exceeded, "smtplib.message.too-many-custom-fields");
         return;
      end if;

      Builder.Custom_Count := Builder.Custom_Count + 1;
      Builder.Customs (Builder.Custom_Count) :=
        (Name  => Custom_Name_Store.Clamp (Name),
         Value => Custom_Value_Store.Clamp (Value));
      Outcome := Success_Outcome;
   end Add_Custom_Field;

   ---------------------------------------------------------------------------
   --  Finalization
   ---------------------------------------------------------------------------

   procedure Finalize
     (Builder    : Message_Builder;
      Clock      : in out Clock_Provider'Class;
      Ids        : in out Message_Id_Provider'Class;
      Boundaries : in out Boundary_Provider'Class;
      Message    : out Finalized_Message;
      Outcome    : out Build_Outcome;
      Policy     : Finalize_Policy := Default_Finalize_Policy)
   is
      use Smtplib.Headers;
      use type Smtplib.Mime.Entity_Kind;

      Set          : Header_Set := Empty_Set (Builder.Limits);
      The_Date     : Header_Date;
      The_Id       : Message_Id;
      Build_Failed : Boolean := False;
      Build_Err    : Smtplib.Errors.Error;

      --  Apply one header set operation, remembering the first failure.
      procedure Try (R : Set_Result) is
      begin
         if Build_Failed then
            return;
         end if;
         if Is_Success (R) then
            Set := Value (R);
         else
            Build_Failed := True;
            Build_Err := Smtplib.Headers.Error (R);
         end if;
      end Try;
   begin
      --  1. From must be present and non-empty.
      if not Builder.Has_From or else Count (Builder.From_Value) = 0 then
         Outcome := Fail (Invalid_Input, "smtplib.message.missing-from");
         return;
      end if;

      --  2. Sender is required when From carries more than one mailbox.
      if Count (Builder.From_Value) > 1 and then not Builder.Has_Sender then
         Outcome := Fail (Invalid_Input, "smtplib.message.sender-required");
         return;
      end if;

      --  3. Date: set, generated, or a failure.
      if Builder.Has_Date then
         The_Date := Builder.Date_Value;
      elsif Policy.Generate_Date then
         Read_Now (Clock, The_Date);
      else
         Outcome := Fail (Invalid_Input, "smtplib.message.missing-date");
         return;
      end if;

      --  4. Message-ID: set, generated, or a failure.
      if Builder.Has_Message_Id then
         The_Id := Builder.Message_Id_Value;
      elsif Policy.Generate_Message_Id then
         Next_Message_Id (Ids, The_Id);
      else
         Outcome := Fail (Invalid_Input, "smtplib.message.missing-message-id");
         return;
      end if;

      --  5. A structurally valid root MIME entity must be present.
      if not Builder.Has_Root then
         Outcome := Fail (Invalid_Input, "smtplib.message.missing-root");
         return;
      end if;
      if Smtplib.Mime.Node_Count (Builder.Root_Value) < 1
        or else Smtplib.Mime.Root (Builder.Root_Value)
                  not in 1 .. Smtplib.Mime.Node_Count (Builder.Root_Value)
        or else Smtplib.Mime.Depth (Builder.Root_Value) < 1
      then
         Outcome := Fail (Malformed_Input, "smtplib.message.invalid-root");
         return;
      end if;

      --  6. Build the header set. Each Set_* re-asserts the Headers invariants
      --  (singleton multiplicity, header count, no CR/LF injection); the first
      --  failure is propagated.
      Try (Set_Date (Set, The_Date));
      Try (Set_From (Set, Builder.From_Value));
      Try (Set_Message_Id (Set, The_Id));
      Try (Set_Mime_Version (Set, Builder.Mime_Version_Value));

      if Builder.Has_Sender then
         Try (Set_Sender (Set, Builder.Sender_Value));
      end if;
      if Builder.Has_Reply_To then
         Try (Set_Reply_To (Set, Builder.Reply_To_Value));
      end if;
      if Count (Builder.To_Value) > 0 then
         Try (Set_To (Set, Builder.To_Value));
      end if;
      if Count (Builder.Cc_Value) > 0 then
         Try (Set_Cc (Set, Builder.Cc_Value));
      end if;
      if Policy.Bcc = Include_Bcc_Header
        and then Count (Builder.Bcc_Value) > 0
      then
         Try (Set_Bcc (Set, Builder.Bcc_Value));
      end if;
      if Builder.Has_Subject then
         Try (Set_Subject (Set, Builder.Subject_Value));
      end if;
      if Builder.Has_In_Reply_To then
         Try (Set_In_Reply_To (Set, Builder.In_Reply_To_Value));
      end if;
      if Builder.Has_References then
         Try (Set_References (Set, Builder.References_Value));
      end if;

      for I in 1 .. Builder.Custom_Count loop
         Try (Add_Custom_Field
                (Set,
                 Custom_Name_Store.To_String (Builder.Customs (I).Name),
                 Custom_Value_Store.To_String (Builder.Customs (I).Value)));
      end loop;

      if Build_Failed then
         Outcome := (Ok => False, The_Error => Build_Err);
         return;
      end if;

      --  7. Freeze the MIME boundary delimiters -- one per multipart entity, in
      --  node order, computed ONCE from the boundary provider (MIME-003).
      declare
         N     : constant Natural := Smtplib.Mime.Node_Count (Builder.Root_Value);
         Count : Natural := 0;
      begin
         for Node in 1 .. N loop
            exit when Count = Max_Boundaries;
            if Smtplib.Mime.Kind (Builder.Root_Value, Node)
                 = Smtplib.Mime.Multipart_Entity
            then
               Count := Count + 1;
               declare
                  Delim : Boundary_Delimiter;
               begin
                  Next_Boundary (Boundaries, Delim);
                  Message.Boundary_Nodes (Count) := Node;
                  Message.Boundary_Values (Count) := Delim;
               end;
            end if;
         end loop;
         Message.Boundary_Total := Count;
      end;

      --  8. Freeze the rest of the message.
      Message.Headers_Value := Set;
      Message.Tree_Value := Builder.Root_Value;
      Message.Date_Value := The_Date;
      Message.Message_Id_Value := The_Id;
      Message.Semantic_Bcc := Builder.Bcc_Value;
      Message.Bcc_In_Header :=
        Policy.Bcc = Include_Bcc_Header and then Count (Builder.Bcc_Value) > 0;
      Message.Present := True;

      Outcome := Success_Outcome;
   end Finalize;

   ---------------------------------------------------------------------------
   --  Finalized-message accessors
   ---------------------------------------------------------------------------

   function Is_Finalized (Message : Finalized_Message) return Boolean is
     (Message.Present);

   function Finalized_Date
     (Message : Finalized_Message) return Smtplib.Headers.Header_Date is
     (Message.Date_Value);

   function Finalized_Message_Id
     (Message : Finalized_Message) return Smtplib.Headers.Message_Id is
     (Message.Message_Id_Value);

   function Boundary_Count (Message : Finalized_Message) return Natural is
     (Message.Boundary_Total);

   function Boundary_Node
     (Message : Finalized_Message;
      Index   : Positive) return Smtplib.Mime.Node_Reference is
     (Message.Boundary_Nodes (Index));

   function Boundary
     (Message : Finalized_Message; Index : Positive) return String is
     (To_String (Message.Boundary_Values (Index)));

   function Bcc_Header_Present (Message : Finalized_Message) return Boolean is
     (Message.Bcc_In_Header);

   function Fields
     (Message : Finalized_Message) return Smtplib.Headers.Header_Set is
     (Message.Headers_Value);

   function Body_Tree
     (Message : Finalized_Message) return Smtplib.Mime.Mime_Tree is
     (Message.Tree_Value);

   ---------------------------------------------------------------------------
   --  Envelope derivation
   ---------------------------------------------------------------------------

   function Derive_Envelope
     (Message : Finalized_Message;
      Options : Smtplib.Envelopes.Envelope_Options :=
        Smtplib.Envelopes.Default_Envelope_Options) return Envelope_Outcome
   is
      package H renames Smtplib.Headers;
      package A renames Smtplib.Addresses;
      package V renames Smtplib.Envelopes;

      Env    : V.Envelope;
      Failed : Boolean := False;
      Err    : Smtplib.Errors.Error;

      --  The reverse path: Sender when present, else the first From mailbox.
      function Reverse_Of return A.Reverse_Path is
      begin
         if H.Has_Sender (Message.Headers_Value) then
            return A.Reverse_Path_Of
                     (A.Mailbox (H.Sender (Message.Headers_Value)));
         else
            return A.Reverse_Path_Of
                     (A.Mailbox
                        (H.Element (H.From (Message.Headers_Value), 1)));
         end if;
      end Reverse_Of;

      --  Add one mailbox as a recipient, preserving order and duplicates.
      procedure Add_Path (Mbox : A.Envelope_Mailbox) is
         R : constant V.Add_Result :=
           V.Add_Recipient (Env, A.Forward_Path_Of (Mbox));
      begin
         if Failed then
            return;
         end if;
         if V.Is_Success (R) then
            Env := V.Value (R);
         else
            Failed := True;
            Err := V.Error (R);
         end if;
      end Add_Path;

      --  Expand one header address into recipients (a group yields each member).
      procedure Add_Address (Addr : A.Header_Address) is
      begin
         if A.Is_Group (Addr) then
            declare
               Grp : constant A.Address_Group := A.As_Group (Addr);
            begin
               for I in 1 .. A.Member_Count (Grp) loop
                  Add_Path (A.Mailbox (A.Member (Grp, I)));
               end loop;
            end;
         else
            Add_Path (A.Mailbox (A.As_Mailbox (Addr)));
         end if;
      end Add_Address;

      procedure Add_List (List : H.Address_List) is
      begin
         for I in 1 .. H.Count (List) loop
            Add_Address (H.Element (List, I));
         end loop;
      end Add_List;
   begin
      Env := V.Create_Envelope (Reverse_Of, Options);

      if H.Has_To (Message.Headers_Value) then
         Add_List (H.To (Message.Headers_Value));
      end if;
      if H.Has_Cc (Message.Headers_Value) then
         Add_List (H.Cc (Message.Headers_Value));
      end if;
      Add_List (Message.Semantic_Bcc);

      if Failed then
         return (Ok => False, The_Error => Err);
      end if;
      if V.Recipient_Count (Env) = 0 then
         return
           (Ok        => False,
            The_Error =>
              Smtplib.Errors.Make
                (Kind        => Invalid_Input,
                 Domain      => Envelope_Domain,
                 Phase       => Preparation_Phase,
                 Message_Key => "smtplib.message.no-recipients"));
      end if;
      return (Ok => True, The_Value => Env);
   end Derive_Envelope;

end Smtplib.Messages;
