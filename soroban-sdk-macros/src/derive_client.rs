use itertools::Itertools;
use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Error, FnArg, LitStr, Path, Type, TypePath, TypeReference};

use syn::ext::IdentExt as _;

use crate::{
    attribute::pass_through_attr_to_gen_code, map_type::map_type, stellar_xdr::ScSpecTypeDef,
    symbol, syn_ext,
};

fn is_muxed_address_type(arg: &FnArg) -> bool {
    if let FnArg::Typed(pat_type) = arg {
        if let Ok(ScSpecTypeDef::MuxedAddress) = map_type(&pat_type.ty, true, false) {
            return true;
        }
    }
    false
}

pub fn derive_client_type(crate_path: &Path, ty: &str, name: &str) -> TokenStream {
    let ty_str = quote!(#ty).to_string();
    // Render the Client.
    let client_doc = format!("{name} is a client for calling the contract defined in {ty_str}.");
    let client_ident = format_ident!("{}", name);
    let alloc_ident = format_ident!("__{}_alloc", name);
    if cfg!(not(feature = "testutils")) {
        quote! {
            #[doc = #client_doc]
            pub struct #client_ident<'a> {
                pub env: #crate_path::Env,
                pub address: #crate_path::Address,
                #[doc(hidden)]
                _phantom: core::marker::PhantomData<&'a ()>,
            }

            impl<'a> #client_ident<'a> {
                pub fn new(env: &#crate_path::Env, address: &#crate_path::Address) -> Self {
                    Self {
                        env: env.clone(),
                        address: address.clone(),
                        _phantom: core::marker::PhantomData,
                    }
                }
            }
        }
    } else {
        quote! {
            // The authorizers field needs an alloc Vec path at item scope; use a
            // per-client alias to avoid duplicate extern crate names when multiple
            // clients expand in one module.
            extern crate alloc as #alloc_ident;

            #[doc = #client_doc]
            pub struct #client_ident<'a> {
                pub env: #crate_path::Env,
                pub address: #crate_path::Address,
                #[doc(hidden)]
                set_auths: Option<&'a [#crate_path::xdr::SorobanAuthorizationEntry]>,
                #[doc(hidden)]
                mock_auths: Option<&'a [#crate_path::testutils::MockAuth<'a>]>,
                #[doc(hidden)]
                authorizers: #alloc_ident::vec::Vec<&'a #crate_path::Address>,
                #[doc(hidden)]
                mock_all_auths: bool,
                #[doc(hidden)]
                allow_non_root_auth: bool,
            }

            impl<'a> #client_ident<'a> {
                pub fn new(env: &#crate_path::Env, address: &#crate_path::Address) -> Self {
                    Self {
                        env: env.clone(),
                        address: address.clone(),
                        set_auths: None,
                        mock_auths: None,
                        authorizers: #alloc_ident::vec::Vec::new(),
                        mock_all_auths: false,
                        allow_non_root_auth: false,
                    }
                }

                /// Set authorizations in the environment which will be consumed by
                /// contracts when they invoke `Address::require_auth` or
                /// `Address::require_auth_for_args` functions.
                ///
                /// Requires valid signatures for the authorization to be successful.
                /// To mock auth without requiring valid signatures, use `mock_auths`.
                ///
                /// See `soroban_sdk::Env::set_auths` for more details and examples.
                pub fn set_auths(&self, auths: &'a [#crate_path::xdr::SorobanAuthorizationEntry]) -> Self {
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: Some(auths),
                        mock_auths: self.mock_auths.clone(),
                        authorizers: #alloc_ident::vec::Vec::new(),
                        mock_all_auths: false,
                        allow_non_root_auth: false,
                    }
                }

                /// Mock authorizations in the environment which will cause matching invokes
                /// of `Address::require_auth` and `Address::require_auth_for_args` to
                /// pass.
                ///
                /// See `soroban_sdk::Env::mock_auths` for more details and examples.
                pub fn mock_auths(&self, mock_auths: &'a [#crate_path::testutils::MockAuth<'a>]) -> Self {
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: self.set_auths.clone(),
                        mock_auths: Some(mock_auths),
                        authorizers: #alloc_ident::vec::Vec::new(),
                        mock_all_auths: false,
                        allow_non_root_auth: false,
                    }
                }

                /// Return a client that mocks authorization from an address for all
                /// calls made through the returned client.
                ///
                /// This is a convenience wrapper around `mock_auths` for the common
                /// case where the call to `Address::require_auth` authorizes the same
                /// arguments as the generated client method invocation. It only mocks
                /// the root invocation, synthesizes auth arguments from the generated
                /// method's own arguments, and does not mock nested sub-invocations or
                /// custom `require_auth_for_args` arguments.
                ///
                /// This replaces any previously configured `set_auths`, `mock_auths`,
                /// or `mock_all_auths` behavior on the returned client. The
                /// authorizing address is retained on that returned client for all
                /// subsequent calls made through it. Use `mock_auths` or `set_auths`
                /// when a call needs custom auth arguments, nested sub-invocations, or
                /// real authorization entries.
                pub fn authorize(&self, address: &'a #crate_path::Address) -> Self {
                    let mut authorizers = self.authorizers.clone();
                    authorizers.push(address);
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: None,
                        mock_auths: None,
                        authorizers,
                        mock_all_auths: false,
                        allow_non_root_auth: false,
                    }
                }

                /// Return a client that mocks authorization from multiple addresses
                /// for all calls made through the returned client.
                ///
                /// This is a convenience wrapper around `mock_auths` for the common
                /// case where calls to `Address::require_auth` authorize the same
                /// arguments as the generated client method invocation. It only mocks
                /// the root invocation, synthesizes auth arguments from the generated
                /// method's own arguments, and does not mock nested sub-invocations or
                /// custom `require_auth_for_args` arguments.
                ///
                /// This replaces any previously configured `set_auths`, `mock_auths`,
                /// or `mock_all_auths` behavior on the returned client. The
                /// authorizing addresses are retained on that returned client for all
                /// subsequent calls made through it. Use `mock_auths` or `set_auths`
                /// when a call needs custom auth arguments, nested sub-invocations, or
                /// real authorization entries.
                pub fn authorize_all(&self, addresses: &[&'a #crate_path::Address]) -> Self {
                    let mut authorizers = self.authorizers.clone();
                    authorizers.extend_from_slice(addresses);
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: None,
                        mock_auths: None,
                        authorizers,
                        mock_all_auths: false,
                        allow_non_root_auth: false,
                    }
                }

                /// Mock all calls to the `Address::require_auth` and
                /// `Address::require_auth_for_args` functions in invoked contracts,
                /// having them succeed as if authorization was provided.
                ///
                /// See `soroban_sdk::Env::mock_all_auths` for more details and
                /// examples.
                pub fn mock_all_auths(&self) -> Self {
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: None,
                        mock_auths: None,
                        authorizers: #alloc_ident::vec::Vec::new(),
                        mock_all_auths: true,
                        allow_non_root_auth: false,
                    }
                }

                /// A version of `mock_all_auths` that allows authorizations that
                /// are not present in the root invocation.
                ///
                /// Refer to `mock_all_auths` documentation for details and
                /// prefer using `mock_all_auths` unless non-root authorization is
                /// required.
                ///
                /// See `soroban_sdk::Env::mock_all_auths_allowing_non_root_auth`
                /// for more details and examples.
                pub fn mock_all_auths_allowing_non_root_auth(&self) -> Self {
                    Self {
                        env: self.env.clone(),
                        address: self.address.clone(),
                        set_auths: None,
                        mock_auths: None,
                        authorizers: #alloc_ident::vec::Vec::new(),
                        mock_all_auths: true,
                        allow_non_root_auth: true,
                    }
                }
            }
        }
    }
}

pub fn derive_client_impl(crate_path: &Path, name: &str, fns: &[syn_ext::Fn]) -> TokenStream {
    // Map the traits methods to methods for the Client.
    let mut errors = Vec::<Error>::new();
    let alloc_ident = format_ident!("__{}_alloc", name);
    let fns: Vec<_> = fns
        .iter()
        .filter(|f| {
            // Skip generating client functions for calling contract functions
            // that start with '__', because the Soroban Env won't let those
            // functions be invoked directly as they're reserved for callbacks
            // and hooks. Check the Soroban-facing name so a raw-identifier
            // spelling like `r#__check_auth` can't slip past this filter and then
            // still export as `__check_auth`.
            !f.ident.unraw().to_string().starts_with("__")
        })
        .map(|f| {
            let fn_ident = &f.ident;
            let fn_name = fn_ident.unraw().to_string();
            let fn_try_ident = format_ident!("try_{}", &fn_name);
            let fn_name_symbol = symbol::short_or_long(
                crate_path,
                quote!(&self.env),
                &LitStr::new(&fn_name, fn_ident.span()),
            );

            // Check for the Env argument.
            let env_input = f.inputs.first().and_then(|a| match a {
                FnArg::Typed(pat_type) => {
                    let mut ty = &*pat_type.ty;
                    if let Type::Reference(TypeReference { elem, .. }) = ty {
                        ty = elem;
                    }
                    if let Type::Path(TypePath {
                        path: syn::Path { segments, .. },
                        ..
                    }) = ty
                    {
                        if segments.last().map_or(false, |s| s.ident == "Env") {
                            Some(())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                FnArg::Receiver(_) => None,
            });

            // Map all remaining inputs.
            let (fn_input_types, fn_input_conversions): (Vec<_>, Vec<_>) = f
                .inputs
                .iter()
                .skip(if env_input.is_some() { 1 } else { 0 })
                .map(|t| {
                    let ident = match syn_ext::fn_arg_ident(t) {
                        Ok(ident) => ident,
                        Err(e) => {
                            errors.push(e);
                            format_ident!("_")
                        }
                    };

                    let is_muxed_address = is_muxed_address_type(t);
                    let converted_type = if is_muxed_address {
                        syn_ext::fn_arg_make_into(t)
                    } else {
                        syn_ext::fn_arg_make_ref(t, None)
                    };

                    // Generate argument conversion into Val
                    let conversion = if is_muxed_address {
                        quote! { #ident.into().into_val(&self.env) }
                    } else {
                        quote! { #ident.into_val(&self.env) }
                    };

                    (converted_type, conversion)
                })
                .multiunzip();
            let fn_output = f.output();
            let fn_try_output = f.try_output(crate_path);
            let fn_attrs = f
                .attrs
                .iter()
                .filter(|attr| pass_through_attr_to_gen_code(attr))
                .collect::<Vec<_>>();
            if cfg!(not(feature = "testutils")) {
                quote! {
                    #(#fn_attrs)*
                    pub fn #fn_ident(&self, #(#fn_input_types),*) -> #fn_output {
                        use core::ops::Not;
                        use #crate_path::{IntoVal,FromVal};
                        let res = self.env.invoke_contract(
                            &self.address,
                            &#fn_name_symbol,
                            #crate_path::vec![&self.env, #(#fn_input_conversions),*],
                        );
                        res
                    }

                    #(#fn_attrs)*
                    pub fn #fn_try_ident(&self, #(#fn_input_types),*) -> #fn_try_output {
                        use #crate_path::{IntoVal,FromVal};
                        let res = self.env.try_invoke_contract(
                            &self.address,
                            &#fn_name_symbol,
                            #crate_path::vec![&self.env, #(#fn_input_conversions),*],
                        );
                        res
                    }
                }
            } else {
                quote! {
                    #(#fn_attrs)*
                    pub fn #fn_ident(&self, #(#fn_input_types),*) -> #fn_output {
                        use core::ops::Not;
                        use #crate_path::{IntoVal,FromVal};
                        let args = #crate_path::vec![&self.env, #(#fn_input_conversions),*];
                        let old_auth_manager = self.env.in_contract().not().then(||
                            self.env.host().snapshot_auth_manager().unwrap()
                        );
                        {
                            if let Some(set_auths) = self.set_auths {
                                self.env.set_auths(set_auths);
                            }
                            if let Some(mock_auths) = self.mock_auths {
                                self.env.mock_auths(mock_auths);
                            }
                            if !self.authorizers.is_empty() {
                                let mock_invoke = #crate_path::testutils::MockAuthInvoke {
                                    contract: &self.address,
                                    fn_name: #fn_name,
                                    args: args.clone(),
                                    sub_invokes: &[],
                                };
                                let mock_auths = self.authorizers.iter()
                                    .map(|address| #crate_path::testutils::MockAuth {
                                        address,
                                        invoke: &mock_invoke,
                                    })
                                    .collect::<#alloc_ident::vec::Vec<_>>();
                                self.env.mock_auths(&mock_auths);
                            }
                            if self.mock_all_auths {
                                if self.allow_non_root_auth {
                                    self.env.mock_all_auths_allowing_non_root_auth();
                                } else {
                                    self.env.mock_all_auths();
                                }
                            }
                        }
                        let res = self.env.invoke_contract(
                            &self.address,
                            &#fn_name_symbol,
                            args,
                        );
                        if let Some(old_auth_manager) = old_auth_manager {
                            self.env.host().set_auth_manager(old_auth_manager).unwrap();
                        }
                        res
                    }

                    #(#fn_attrs)*
                    pub fn #fn_try_ident(&self, #(#fn_input_types),*) -> #fn_try_output {
                        use core::ops::Not;
                        use #crate_path::{IntoVal,FromVal};
                        let args = #crate_path::vec![&self.env, #(#fn_input_conversions),*];
                        let old_auth_manager = self.env.in_contract().not().then(||
                            self.env.host().snapshot_auth_manager().unwrap()
                        );
                        {
                            if let Some(set_auths) = self.set_auths {
                                self.env.set_auths(set_auths);
                            }
                            if let Some(mock_auths) = self.mock_auths {
                                self.env.mock_auths(mock_auths);
                            }
                            if !self.authorizers.is_empty() {
                                let mock_invoke = #crate_path::testutils::MockAuthInvoke {
                                    contract: &self.address,
                                    fn_name: #fn_name,
                                    args: args.clone(),
                                    sub_invokes: &[],
                                };
                                let mock_auths = self.authorizers.iter()
                                    .map(|address| #crate_path::testutils::MockAuth {
                                        address,
                                        invoke: &mock_invoke,
                                    })
                                    .collect::<#alloc_ident::vec::Vec<_>>();
                                self.env.mock_auths(&mock_auths);
                            }
                            if self.mock_all_auths {
                                if self.allow_non_root_auth {
                                    self.env.mock_all_auths_allowing_non_root_auth();
                                } else {
                                    self.env.mock_all_auths();
                                }
                            }
                        }
                        let res = self.env.try_invoke_contract(
                            &self.address,
                            &#fn_name_symbol,
                            args,
                        );
                        if let Some(old_auth_manager) = old_auth_manager {
                            self.env.host().set_auth_manager(old_auth_manager).unwrap();
                        }
                        res
                    }
                }
            }
        })
        .collect();

    // If errors have occurred, render them instead.
    if !errors.is_empty() {
        let compile_errors = errors.iter().map(Error::to_compile_error);
        return quote! { #(#compile_errors)* };
    }

    // Render the Client.
    let client_ident = format_ident!("{}", name);
    quote! {
        impl<'a> #client_ident<'a> {
            #(#fns)*
        }
    }
}
