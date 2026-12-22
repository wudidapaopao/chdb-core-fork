# Lab: the gem's extconf.rb downloads the engine with URI.open. Loaded through RUBYOPT, this makes it read the archive
# of the pull request instead, because no release has it yet.
if File.basename($PROGRAM_NAME) == 'extconf.rb'
  require 'open-uri'
  def URI.open(url, *)
    puts "stub: #{url}"
    File.open(ENV.fetch('LAB_ARCHIVE'), 'rb') { |file| yield file }
  end
end
