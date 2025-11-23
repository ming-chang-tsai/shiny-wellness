library(shiny)
library(httr2)

# Read config from env vars
csip_client_id     <- Sys.getenv("CSIP_CLIENT_ID")
csip_client_secret <- Sys.getenv("CSIP_CLIENT_SECRET")
csip_auth_url      <- Sys.getenv("CSIP_AUTH_URL")
csip_token_url     <- Sys.getenv("CSIP_TOKEN_URL")
csip_redirect_uri  <- Sys.getenv("CSIP_REDIRECT_URI")
csip_scope         <- Sys.getenv("CSIP_SCOPE", "openid profile email")

csip_client <- oauth_client(
  id           = csip_client_id,
  token_url    = csip_token_url,
  secret       = csip_client_secret,
  auth_url     = csip_auth_url,
  redirect_uri = csip_redirect_uri
)

ui <- fluidPage(
  uiOutput("auth_ui"),
  verbatimTextOutput("whoami")
)

server <- function(input, output, session) {
  
  # store tokens in the Shiny session
  user_token <- reactiveVal(NULL)
  
  observe({
    # Check if we just came back from CSI with ?code=...
    query <- parseQueryString(session$clientData$url_search)
    if (!is.null(query$code) && is.null(user_token())) {
      # Exchange code for tokens
      req <- oauth_flow_auth_code(
        client  = csip_client,
        auth_code = query$code,
        redirect_uri = csip_redirect_uri
      )
      user_token(req)
    }
  })
  
  # UI: login vs logged in
  output$auth_ui <- renderUI({
    if (is.null(user_token())) {
      # Build auth URL with state for CSRF + redirect back to this app
      auth_url <- oauth_flow_auth_code_url(
        client  = csip_client,
        scope   = csip_scope
      )
      tags$a(href = auth_url, "Log in with CSI Pacific")
    } else {
      tagList(
        tags$p("Logged in via CSI Pacific"),
        actionButton("logout", "Log out")
      )
    }
  })
  
  # Example call with the access token (userinfo or your own API)
  output$whoami <- renderPrint({
    token <- user_token()
    if (is.null(token)) return("Not logged in")
    
    # Example: call your userinfo endpoint if you have one
    req <- request(Sys.getenv("CSIP_USERINFO_URL")) |>
      req_auth_bearer_token(token = token$access_token)
    
    resp <- req_perform(req)
    resp_body_json(resp)
  })
  
  observeEvent(input$logout, {
    user_token(NULL)
    # Optional: redirect to a clean URL without ?code
    session$sendCustomMessage("reload", list())
  })
}

shinyApp(ui, server)
