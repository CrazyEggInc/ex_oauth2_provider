defmodule ExOauth2Provider.Authorization.Utils.Response do
  @moduledoc false

  alias ExOauth2Provider.{RedirectURI, Scopes, Utils}
  alias Ecto.Schema

  @type native_redirect :: {:native_redirect, %{code: binary()}}
  @type redirect :: {:redirect, binary()}
  @type error :: {:error, map(), integer()}
  @type success :: {:ok, Schema.t(), [binary()]}

  @doc false
  @spec error_response({:error, map()}, keyword()) :: error() | redirect() | native_redirect()
  def error_response({:error, %{error: error} = params}, config),
    do: build_response(params, error, config)

  @doc false
  @spec preauthorize_response({:ok, map()} | {:error, map()}, keyword()) ::
          success() | error() | redirect() | native_redirect()
  def preauthorize_response({:ok, %{grant: grant} = params}, config),
    do: build_response(params, %{code: grant.token}, config)

  def preauthorize_response({:ok, %{client: client, request: %{"scope" => scopes}}}, _config),
    do: {:ok, client, Scopes.to_list(scopes)}

  # Nobody has approved the client yet, and a redirect URI is whatever its registrant chose, so a refused request is
  # answered to the caller and never redirected (open redirection, RFC 9700 section 4.11.2).
  def preauthorize_response({:error, params}, _config),
    do: build_standard_response(params, nil)

  @doc false
  @spec authorize_response({:ok, map()} | {:error, map()}, keyword()) ::
          success() | error() | redirect() | native_redirect()
  def authorize_response({:ok, %{grant: grant} = params}, config),
    do: build_response(params, %{code: grant.token}, config)

  def authorize_response({:error, %{error: error} = params}, config),
    do: build_response(params, error, config)

  @doc false
  @spec deny_response({:error, map()}, keyword()) :: error() | redirect() | native_redirect()
  def deny_response({:error, %{error: error} = params}, config),
    do: build_response(params, error, config)

  defp build_response(%{request: request} = params, payload, config) do
    payload = add_state(payload, request)

    case can_redirect?(params, config) do
      true -> build_redirect_response(params, payload, config)
      _ -> build_standard_response(params, payload)
    end
  end

  defp add_state(payload, request) do
    case request["state"] do
      state when is_binary(state) or is_integer(state) ->
        %{"state" => state}
        |> Map.merge(payload)
        |> Utils.remove_empty_values()

      _ ->
        payload
    end
  end

  defp build_redirect_response(%{request: %{"redirect_uri" => redirect_uri}}, payload, config) do
    case RedirectURI.native_redirect_uri?(redirect_uri, config) do
      true -> {:native_redirect, payload}
      _ -> {:redirect, RedirectURI.uri_with_query(redirect_uri, payload)}
    end
  end

  defp build_standard_response(%{grant: _}, payload) do
    {:ok, payload}
  end

  defp build_standard_response(%{error: error, error_http_status: error_http_status}, _) do
    {:error, error, error_http_status}
  end

  # For DB errors
  defp build_standard_response(%{error: error}, _) do
    {:error, error, :bad_request}
  end

  defp can_redirect?(%{error: %{error: :invalid_redirect_uri}}, _config), do: false
  defp can_redirect?(%{error: %{error: :invalid_client}}, _config), do: false

  defp can_redirect?(%{error: %{error: _}, resource_owner: resource_owner}, _config)
       when not is_map(resource_owner),
       do: false

  defp can_redirect?(
         %{
           error: %{error: _error},
           client: %{redirect_uri: client_redirect_uri} = client,
           request: %{"redirect_uri" => redirect_uri}
         },
         config
       )
       when is_binary(redirect_uri) and is_binary(client_redirect_uri) do
    redirect_uri_config =
      Keyword.put(
        config,
        :allow_public_loopback_redirect_uri,
        Map.get(client, :client_type) == "public"
      )

    not RedirectURI.native_redirect_uri?(redirect_uri, config) and
      RedirectURI.valid_for_authorization?(redirect_uri, client_redirect_uri, redirect_uri_config)
  end

  defp can_redirect?(%{error: _}, _config), do: false
  defp can_redirect?(%{request: %{}}, _config), do: true
end
